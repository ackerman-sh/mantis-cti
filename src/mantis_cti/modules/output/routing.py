"""
MANTIS-CTI Alert Router & Connector Interface
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Dispatches high/medium priority findings to configured connectors.

Built-in connectors:
  - SIEM         generic JSON POST (SIEM_WEBHOOK_URL)
  - Slack        block-kit compatible webhook (ALERT_WEBHOOK_URL)
  - Email/SMTP   SMTP relay (MANTIS_SMTP_* env vars)
  - Google       Google Apps Script WebApp POST (MANTIS_GOOGLE_WEBSCRIPT_URL)
                 → Wire your mymail.js endpoint here when ready

Extension:
  Implement ``BaseConnector`` and pass instance to ``AlertRouter(extra_connectors=[...])``.

Connector runs are persisted to the ``connector_runs`` DB table when a store
is available via ``AlertRouter(store=...)``. This powers the /api/connectors
list and telemetry.

Environment variables (all optional — use UI config where possible)
-------------------------------------------------------------------
  SIEM_WEBHOOK_URL               Generic JSON POST target
  ALERT_WEBHOOK_URL              Slack-compatible webhook
  MANTIS_ALERT_EMAIL_TO          Fallback comma-separated recipient list (use UI instead)
  MANTIS_SMTP_HOST               SMTP host (default: localhost)
  MANTIS_SMTP_PORT               SMTP port (default: 587)
  MANTIS_SMTP_USER               SMTP username
  MANTIS_SMTP_PASS               SMTP password
  MANTIS_SMTP_FROM               Sender address
  MANTIS_GOOGLE_WEBSCRIPT_URL    Override Google Apps Script URL (default: production URL)
  MANTIS_MIN_ALERT_PRIORITY      Minimum priority to dispatch (default: high)

Google WebScript (hardcoded production URL — already live):
  https://script.google.com/macros/s/AKfycbyghRKbCBHOJM2usbeLur6um29nXGCMS6ezcJD3cdcYzSd0fs1abjlZr7iHPrtMrAWb/exec

  doPost() expects:
    { to, subject, htmlBody, textBody, attachments: [{contentBase64, mimeType, filename}] }
  Recipients are managed via the UI (stored in connectors.config.recipients JSONB).
"""
from __future__ import annotations

import json
import logging
import os
import smtplib
import time
import traceback
import hashlib
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

from tenacity import retry, stop_after_attempt, wait_exponential, before_sleep_log

logger = logging.getLogger(__name__)

_PRIORITY_ORDER = {"info": -1, "low": 0, "medium": 1, "high": 2, "critical": 3}


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class ConnectorRunResult:
    name:        str
    status:      str          # "ok" | "skipped" | "failed" | "unconfigured"
    duration_ms: int
    payload_bytes: int         = 0
    error:       str | None   = None
    note:        str | None   = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "duration_ms": self.duration_ms,
        }
        if self.payload_bytes:
            d["payload_bytes"] = self.payload_bytes
        if self.error:
            d["error"] = self.error
        if self.note:
            d["note"] = self.note
        return d


# ── Base connector interface ──────────────────────────────────────────────────

class BaseConnector(ABC):
    """
    Extend this to add new output channels.  ``send()`` must be synchronous.
    """
    name: str = "unknown"
    enabled: bool = True

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if all required config (URLs/credentials) is present."""
        ...

    @abstractmethod
    def send(self, payload: dict[str, Any], finding_id: int) -> ConnectorRunResult:
        """
        Dispatch the finding payload.  Must not raise — return a failed result instead.
        """
        ...

    def dry_run(self) -> dict[str, Any]:
        """
        Validate configuration without actually sending.
        Returns ``{"ok": True/False, "result": ..., "note": ...}``.
        """
        if not self.is_configured():
            return {"ok": False, "result": "unconfigured", "note": f"{self.name}: missing env vars / config"}
        return {"ok": True, "result": "configured", "note": f"{self.name}: config appears valid (no actual send)"}


# ── HTTP transport helper (shared by SIEM, Slack, Google) ────────────────────

class _HttpPostMixin:
    """Adds a retry-enabled JSON POST helper."""

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=1, max=10),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    def _post_json(self, url: str, payload: dict[str, Any], label: str = "") -> int:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "MANTIS-CTI/2.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
        logger.info(f"[{label}] POST OK → HTTP {status}")
        return status


# ── SIEM connector ────────────────────────────────────────────────────────────

class SiemConnector(_HttpPostMixin, BaseConnector):
    name = "siem"

    def __init__(self) -> None:
        self.url = os.environ.get("SIEM_WEBHOOK_URL", "").strip()

    def is_configured(self) -> bool:
        return bool(self.url)

    def send(self, payload: dict[str, Any], finding_id: int) -> ConnectorRunResult:
        t0 = time.monotonic()
        raw = json.dumps(payload).encode()
        if not self.is_configured():
            return ConnectorRunResult(self.name, "unconfigured", 0, note="SIEM_WEBHOOK_URL not set")
        try:
            self._post_json(self.url, payload, label="SIEM")
            return ConnectorRunResult(self.name, "ok", int((time.monotonic()-t0)*1000), payload_bytes=len(raw))
        except Exception as exc:
            return ConnectorRunResult(self.name, "failed", int((time.monotonic()-t0)*1000), error=str(exc))

    def dry_run(self) -> dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "result": "unconfigured", "note": "Set SIEM_WEBHOOK_URL"}
        # Attempt a HEAD-like probe — send minimal payload
        try:
            self._post_json(self.url, {"test": True, "source": "mantis-cti"}, label="SIEM-DryRun")
            return {"ok": True, "result": "reachable", "note": "SIEM endpoint responded"}
        except Exception as exc:
            return {"ok": False, "result": "failed", "note": str(exc)}


# ── Slack connector ───────────────────────────────────────────────────────────

class SlackConnector(_HttpPostMixin, BaseConnector):
    name = "slack"

    def __init__(self) -> None:
        self.url = os.environ.get("ALERT_WEBHOOK_URL", "").strip()

    def is_configured(self) -> bool:
        return bool(self.url)

    def send(self, payload: dict[str, Any], finding_id: int) -> ConnectorRunResult:
        t0 = time.monotonic()
        if not self.is_configured():
            return ConnectorRunResult(self.name, "unconfigured", 0, note="ALERT_WEBHOOK_URL not set")
        slack_payload = _build_slack_payload(payload)
        raw = json.dumps(slack_payload).encode()
        try:
            self._post_json(self.url, slack_payload, label="Slack")
            return ConnectorRunResult(self.name, "ok", int((time.monotonic()-t0)*1000), payload_bytes=len(raw))
        except Exception as exc:
            return ConnectorRunResult(self.name, "failed", int((time.monotonic()-t0)*1000), error=str(exc))

    def dry_run(self) -> dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "result": "unconfigured", "note": "Set ALERT_WEBHOOK_URL"}
        return {"ok": True, "result": "configured", "note": "Slack webhook URL is set"}


# ── Google Apps Script / mymail.js connector ──────────────────────────────────

# Production WebScript URL (hardcoded — override with MANTIS_GOOGLE_WEBSCRIPT_URL env var)
_GOOGLE_WEBSCRIPT_DEFAULT_URL = (
    "https://script.google.com/macros/s/"
    "AKfycbyghRKbCBHOJM2usbeLur6um29nXGCMS6ezcJD3cdcYzSd0fs1abjlZr7iHPrtMrAWb/exec"
)


class GoogleWebScriptConnector(_HttpPostMixin, BaseConnector):
    """
    Google Apps Script WebApp connector.

    Production URL is hardcoded — override with MANTIS_GOOGLE_WEBSCRIPT_URL.
    Recipients are managed through the UI (stored in connectors.config.recipients).
    Env-var fallback: MANTIS_ALERT_EMAIL_TO (comma-separated).

    doPost() contract (matches the deployed Apps Script):
      POST JSON body:
        {
          "to":          "recipient@example.com",   # or "a@x.com, b@x.com"
          "subject":     "MANTIS-CTI Alert — HIGH",
          "htmlBody":    "<html>...</html>",
          "textBody":    "Plain text fallback",
          "attachments": []                          # list of base64 blobs
        }
      Response: { "status": "sent", "attachmentCount": N }
    """
    name = "email"

    def __init__(self, recipients: list[str] | None = None) -> None:
        # URL: env override → production default
        self.webscript_url = (
            os.environ.get("MANTIS_GOOGLE_WEBSCRIPT_URL", "").strip()
            or _GOOGLE_WEBSCRIPT_DEFAULT_URL
        )
        # Recipients: injected by AlertRouter from DB config → env fallback
        self._recipients: list[str] = recipients or [
            a.strip()
            for a in os.environ.get("MANTIS_ALERT_EMAIL_TO", "").split(",")
            if a.strip()
        ]

    def set_recipients(self, recipients: list[str]) -> None:
        """Called by AlertRouter when DB config is refreshed."""
        self._recipients = [r.strip() for r in recipients if r.strip()]

    def is_configured(self) -> bool:
        return bool(self.webscript_url and self._recipients)

    def send(self, payload: dict[str, Any], finding_id: int) -> ConnectorRunResult:
        t0 = time.monotonic()
        if not self.is_configured():
            return ConnectorRunResult(
                self.name, "unconfigured", 0,
                note="No recipients configured. Add recipients in Connectors → Email.",
            )
        total_bytes = 0
        errors: list[str] = []
        for recipient in self._recipients:
            gp = _build_google_payload(payload, recipient)
            raw = json.dumps(gp).encode()
            try:
                resp_bytes = self._post_json(self.webscript_url, gp, label=f"Google→{recipient}")
                total_bytes += len(raw)
            except Exception as exc:
                errors.append(f"{recipient}: {exc}")
        if errors and len(errors) == len(self._recipients):
            return ConnectorRunResult(self.name, "failed", int((time.monotonic()-t0)*1000),
                                      error="; ".join(errors))
        return ConnectorRunResult(self.name, "ok", int((time.monotonic()-t0)*1000),
                                  payload_bytes=total_bytes,
                                  note=f"Sent to {len(self._recipients)-len(errors)}/{len(self._recipients)} recipients")

    def send_to_recipients(
        self, payload: dict[str, Any], finding_id: int, recipients: list[str]
    ) -> ConnectorRunResult:
        """Send to a specific list — used for test emails from the UI."""
        orig = self._recipients
        self._recipients = recipients
        result = self.send(payload, finding_id)
        self._recipients = orig
        return result

    def dry_run(self) -> dict[str, Any]:
        recipient_info = f"{len(self._recipients)} recipient(s) configured" if self._recipients else "No recipients"
        if not self._recipients:
            return {
                "ok": False,
                "result": "no_recipients",
                "note": "Add at least one recipient in Connectors → Email (or set MANTIS_ALERT_EMAIL_TO).",
            }
        # Probe the endpoint with a ping payload
        try:
            self._post_json(
                self.webscript_url,
                {"to": self._recipients[0], "subject": "MANTIS-CTI ping",
                 "htmlBody": "<p>Connectivity test from MANTIS-CTI.</p>",
                 "textBody": "Connectivity test from MANTIS-CTI.",
                 "attachments": []},
                label="Google-DryRun",
            )
            return {"ok": True, "result": "reachable",
                    "note": f"WebScript responded. {recipient_info}."}
        except Exception as exc:
            return {"ok": False, "result": "failed", "note": str(exc)}


# ── SMTP email connector (legacy / direct SMTP) ───────────────────────────────

class SmtpEmailConnector(BaseConnector):
    """
    Direct SMTP connector.
    Use GoogleWebScriptConnector instead if you have the WebScripts URL.
    """
    name = "smtp_email"

    def __init__(self) -> None:
        self.email_to = [
            a.strip() for a in os.environ.get("MANTIS_ALERT_EMAIL_TO", "").split(",") if a.strip()
        ]
        self.smtp_host = os.environ.get("MANTIS_SMTP_HOST", "localhost")
        self.smtp_port = int(os.environ.get("MANTIS_SMTP_PORT", "587"))
        self.smtp_user = os.environ.get("MANTIS_SMTP_USER", "")
        self.smtp_pass = os.environ.get("MANTIS_SMTP_PASS", "")
        self.smtp_from = os.environ.get("MANTIS_SMTP_FROM", "mantis-cti@localhost")

    def is_configured(self) -> bool:
        return bool(self.email_to and self.smtp_host)

    def send(self, payload: dict[str, Any], finding_id: int) -> ConnectorRunResult:
        t0 = time.monotonic()
        if not self.is_configured():
            return ConnectorRunResult(self.name, "unconfigured", 0, note="No MANTIS_ALERT_EMAIL_TO set")
        try:
            _send_smtp(payload, self.email_to, self.smtp_host, self.smtp_port,
                       self.smtp_user, self.smtp_pass, self.smtp_from)
            return ConnectorRunResult(self.name, "ok", int((time.monotonic()-t0)*1000))
        except Exception as exc:
            return ConnectorRunResult(self.name, "failed", int((time.monotonic()-t0)*1000), error=str(exc))


# ── Payload builders ──────────────────────────────────────────────────────────

def _build_payload(finding: Any, finding_id: int) -> dict[str, Any]:
    if isinstance(finding, dict):
        artifacts = finding.get("artifacts") or {}
        return {
            "finding_id": finding_id,
            "source_url": finding.get("source_url", ""),
            "priority": finding.get("priority", "medium"),
            "score": finding.get("score", 0),
            "summary": finding.get("summary", ""),
            "tlp": finding.get("tlp", "TLP:AMBER"),
            "analysis_mode": finding.get("analysis_mode", "heuristic"),
            "indicators": {
                "urls": len(artifacts.get("urls") or []),
                "onion_links": len(artifacts.get("onion_links") or []),
                "domains": len(artifacts.get("domains") or []),
                "ips": len(artifacts.get("ip_addresses") or []),
                "hashes": len(artifacts.get("hashes") or []),
                "cves": len(artifacts.get("cve_ids") or []),
                "crypto_addresses": len(artifacts.get("crypto_addresses") or []),
            },
            "attack_techniques": [
                {"technique_id": m.get("technique_id"), "technique_name": m.get("technique_name", "")}
                for m in (finding.get("mappings") or [])
                if isinstance(m, dict)
            ],
        }
    # Dataclass path
    a = getattr(finding, "artifacts", None)
    assessment = getattr(finding, "assessment", None)
    return {
        "finding_id": finding_id,
        "source_url": finding.source_url,
        "priority": getattr(assessment, "priority", getattr(finding, "priority", "medium")),
        "score": getattr(assessment, "score", getattr(finding, "score", 0)),
        "summary": finding.summary,
        "tlp": getattr(finding, "tlp", "TLP:AMBER"),
        "analysis_mode": getattr(finding, "analysis_mode", "heuristic"),
        "indicators": {
            "urls": len(getattr(a, "urls", [])),
            "onion_links": len(getattr(a, "onion_links", [])),
            "domains": len(getattr(a, "domains", [])),
            "ips": len(getattr(a, "ip_addresses", [])),
            "hashes": len(getattr(a, "hashes", [])),
            "cves": len(getattr(a, "cves", getattr(a, "cve_ids", []))),
            "crypto_addresses": len(getattr(a, "crypto_addresses", [])),
        },
        "attack_techniques": [
            {"technique_id": m.technique_id, "technique_name": m.technique_name}
            for m in (getattr(finding, "mappings", []) or [])
        ],
    }


def _derive_confidence(finding: Any) -> float | None:
    mappings = finding.get("mappings") if isinstance(finding, dict) else getattr(finding, "mappings", [])
    scores = [
        float(item.get("confidence", 0.0) if isinstance(item, dict) else getattr(item, "confidence", 0.0))
        for item in (mappings or [])
        if (item.get("confidence") if isinstance(item, dict) else getattr(item, "confidence", None)) is not None
    ]
    if not scores:
        return None
    return round(max(scores), 3)


def _alert_severity(priority: str) -> str:
    priority = (priority or "medium").lower()
    if priority in ("critical", "high", "medium", "low"):
        return priority
    return "medium"


def _build_dedup_key(payload: dict[str, Any]) -> str:
    key_parts = {
        "source_url": payload.get("source_url", ""),
        "priority": payload.get("priority", "medium"),
        "summary": (payload.get("summary", "") or "")[:240].lower(),
        "techniques": sorted(item.get("technique_id", "") for item in (payload.get("attack_techniques") or [])),
    }
    return hashlib.sha256(json.dumps(key_parts, sort_keys=True).encode("utf-8")).hexdigest()


def _build_slack_payload(payload: dict[str, Any]) -> dict[str, Any]:
    score = payload["score"]
    priority = payload["priority"].upper()
    emoji = {"CRITICAL": "🔴🔴", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}.get(priority, "⚪")
    ioc_summary = " | ".join(
        f"{v} {k.replace('_', ' ')}" for k, v in payload["indicators"].items() if v > 0
    ) or "none"
    techniques = ", ".join(m["technique_id"] for m in payload["attack_techniques"]) or "none"
    return {
        "text": f"{emoji} MANTIS-CTI [{priority}] Alert — Score: {score}",
        "attachments": [{
            "color": "#EF4444" if priority in ("HIGH", "CRITICAL") else "#F97316",
            "fields": [
                {"title": "Source",          "value": payload["source_url"], "short": False},
                {"title": "Summary",         "value": payload["summary"][:500], "short": False},
                {"title": "IOCs",            "value": ioc_summary, "short": False},
                {"title": "ATT&CK",          "value": techniques, "short": True},
                {"title": "Score",           "value": str(score), "short": True},
                {"title": "TLP",             "value": payload.get("tlp", "TLP:AMBER"), "short": True},
                {"title": "Analysis Mode",   "value": payload.get("analysis_mode", "heuristic"), "short": True},
            ],
            "footer": f"MANTIS-CTI Finding #{payload['finding_id']}",
            "ts": int(datetime.now(UTC).timestamp()),
        }],
    }


def _build_google_payload(payload: dict[str, Any], recipient: str) -> dict[str, Any]:
    """
    Build the JSON body matching the deployed Google Apps Script doPost() contract:

        doPost(e) reads:
          e.postData.contents → { to, subject, htmlBody, textBody, attachments[] }

    textBody is auto-derived from htmlBody by the script's stripHtml() if omitted,
    but we send both for reliability.
    """
    priority = payload["priority"].upper()
    emoji = {"CRITICAL": "🔴🔴", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}.get(priority, "⚪")
    subject = f"[MANTIS-CTI] {emoji} {priority} Alert — Finding #{payload['finding_id']} (Score {payload['score']})"
    techniques = ", ".join(m["technique_id"] for m in payload["attack_techniques"]) or "none"
    ioc_summary = "; ".join(
        f"{v} {k.replace('_',' ')}" for k, v in payload["indicators"].items() if v > 0
    ) or "none"
    tlp = payload.get("tlp", "TLP:AMBER")
    ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    html_body = f"""\
<html><body style="font-family:Arial,sans-serif;color:#1a1a1a;max-width:680px;margin:auto">
<div style="background:#0f172a;padding:20px 24px;border-radius:8px 8px 0 0">
  <h2 style="color:#f8fafc;margin:0;font-size:18px">{emoji} MANTIS-CTI Threat Alert</h2>
  <p style="color:#94a3b8;margin:4px 0 0;font-size:12px">Finding #{payload['finding_id']} &bull; {ts}</p>
</div>
<div style="border:1px solid #e2e8f0;border-top:none;border-radius:0 0 8px 8px;padding:20px 24px">
  <table style="border-collapse:collapse;width:100%;font-size:14px">
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;width:140px;border:1px solid #e2e8f0">Priority</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0;color:#dc2626;font-weight:700">{priority}</td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">Score</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0">{payload["score"]}/10</td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">TLP</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0">{tlp}</td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">Source</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0"><code style="font-size:12px">{payload["source_url"]}</code></td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">Summary</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0">{payload["summary"]}</td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">IOCs</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0">{ioc_summary}</td></tr>
    <tr><td style="padding:8px 12px;background:#f8fafc;font-weight:600;border:1px solid #e2e8f0">ATT&amp;CK</td>
        <td style="padding:8px 12px;border:1px solid #e2e8f0"><code style="font-size:12px">{techniques}</code></td></tr>
  </table>
  <p style="color:#6b7280;font-size:11px;margin-top:16px;border-top:1px solid #f1f5f9;padding-top:12px">
    Sent by MANTIS-CTI automated alert system. Do not reply to this message.
  </p>
</div>
</body></html>"""

    # Plain-text version (script's stripHtml() will also auto-generate this,
    # but we send it explicitly so Gmail shows clean text)
    text_body = (
        f"MANTIS-CTI {priority} ALERT — Finding #{payload['finding_id']}\n"
        f"{'='*60}\n"
        f"Score    : {payload['score']}/10\n"
        f"TLP      : {tlp}\n"
        f"Source   : {payload['source_url']}\n"
        f"Summary  : {payload['summary']}\n"
        f"IOCs     : {ioc_summary}\n"
        f"ATT&CK   : {techniques}\n"
        f"Time     : {ts}\n"
    )

    return {
        "to": recipient,
        "subject": subject,
        "htmlBody": html_body,       # ← matches doPost(e) → data.htmlBody
        "textBody": text_body,       # ← matches doPost(e) → data.textBody
        "attachments": [],           # ← doPost filters empty array safely
    }


def _send_smtp(
    payload: dict[str, Any],
    email_to: list[str],
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_pass: str,
    smtp_from: str,
) -> None:
    subject = (
        f"[MANTIS-CTI] {payload['priority'].upper()} Finding #{payload['finding_id']} "
        f"— Score {payload['score']}"
    )
    techniques = "\n".join(
        f"  • {m['technique_id']} — {m['technique_name']}"
        for m in payload["attack_techniques"]
    ) or "  (none mapped)"
    body = (
        f"MANTIS-CTI ALERT\n{'='*60}\n"
        f"Priority : {payload['priority'].upper()}\n"
        f"Score    : {payload['score']}\n"
        f"TLP      : {payload.get('tlp','TLP:AMBER')}\n"
        f"Source   : {payload['source_url']}\n\n"
        f"Summary\n{'-'*40}\n{payload['summary']}\n\n"
        f"ATT&CK Techniques\n{'-'*40}\n{techniques}\n"
    )
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = ", ".join(email_to)
    msg.attach(MIMEText(body, "plain"))
    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.ehlo()
        if smtp_port in (587, 465):
            server.starttls()
        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)
        server.sendmail(smtp_from, email_to, msg.as_string())


# ── Priority gating ───────────────────────────────────────────────────────────

def _priority_meets_threshold(finding_priority: str, min_priority: str) -> bool:
    return _PRIORITY_ORDER.get(finding_priority.lower(), -1) >= _PRIORITY_ORDER.get(min_priority.lower(), 2)


# ── AlertRouter ───────────────────────────────────────────────────────────────

class AlertRouter:
    """
    Multi-channel alert dispatcher.

    Parameters
    ----------
    store : optional PostgresStore
        When provided, each connector run is persisted and DB-managed
        recipients are loaded into the Google email connector.
    extra_connectors : list of BaseConnector
        Additional connectors beyond the built-in four.
    """

    def __init__(
        self,
        store: Any = None,
        extra_connectors: list[BaseConnector] | None = None,
    ) -> None:
        self.min_priority = os.environ.get("MANTIS_MIN_ALERT_PRIORITY", "high").lower()
        self.store = store
        # Load DB-managed recipients for the email connector
        self._google_conn = GoogleWebScriptConnector()
        self._reload_recipients()
        self._connectors: list[BaseConnector] = [
            SiemConnector(),
            SlackConnector(),
            self._google_conn,
            SmtpEmailConnector(),
        ] + (extra_connectors or [])

    def _reload_recipients(self) -> None:
        """Load recipients from connectors.config.recipients in DB."""
        if not self.store:
            return
        try:
            cfg = self.store.get_connector_config("email")
            recipients = cfg.get("recipients") or []
            if recipients:
                self._google_conn.set_recipients(recipients)
        except Exception as exc:
            logger.debug(f"[AlertRouter] Could not load email recipients from DB: {exc}")

    # ── Public: connector list (for /api/connectors) ──────────────────────────

    def list_connectors(self) -> list[dict[str, Any]]:
        return [
            {
                "name": c.name,
                "enabled": c.enabled,
                "configured": c.is_configured(),
                **({"recipients": list(c._recipients)} if hasattr(c, "_recipients") else {}),
            }
            for c in self._connectors
        ]

    # ── Public: get email recipients (for /api/connectors/email/recipients) ───

    def get_email_recipients(self) -> list[str]:
        return list(self._google_conn._recipients)

    # ── Public: update email recipients (from UI) ─────────────────────────────

    def set_email_recipients(self, recipients: list[str]) -> None:
        """Save recipients to DB config and refresh the connector."""
        self._google_conn.set_recipients(recipients)
        if self.store:
            try:
                self.store.upsert_connector_config("email", {"recipients": recipients})
            except Exception as exc:
                logger.warning(f"[AlertRouter] Could not persist email recipients: {exc}")

    # ── Public: send test email to specific recipient ─────────────────────────

    def send_test_email(self, recipient: str, finding_id: int = 0) -> dict[str, Any]:
        """Send a test alert email to a specific recipient from the UI."""
        test_payload = {
            "finding_id": finding_id or 0,
            "source_url": "https://mantis-cti.internal/test",
            "priority": "medium",
            "score": 5,
            "summary": "This is a MANTIS-CTI connectivity test email.",
            "tlp": "TLP:GREEN",
            "analysis_mode": "heuristic",
            "indicators": {},
            "attack_techniques": [],
        }
        result = self._google_conn.send_to_recipients(test_payload, 0, [recipient])
        self._persist_run(0, None, result, test_payload)
        return result.to_dict()

    # ── Public: dry-run test (for /api/connectors/{name}/test) ───────────────

    def dry_run(self, connector_name: str) -> dict[str, Any]:
        for c in self._connectors:
            if c.name == connector_name:
                return c.dry_run()
        return {"ok": False, "result": "not_found", "note": f"No connector named {connector_name!r}"}

    # ── Public: dispatch ──────────────────────────────────────────────────────

    def dispatch(self, finding: Any, finding_id: int, source_id: int | None = None) -> dict[str, Any]:
        """
        Evaluate priority threshold and dispatch to all configured connectors.
        Returns a summary of dispatch outcomes plus a list of ConnectorRunResult.
        """
        # Resolve priority for threshold check
        if isinstance(finding, dict):
            priority = finding.get("priority", "medium")
        else:
            assessment = getattr(finding, "assessment", None)
            priority = getattr(assessment, "priority", getattr(finding, "priority", "medium"))

        if not _priority_meets_threshold(priority, self.min_priority):
            logger.debug(
                f"[AlertRouter] Skipping finding #{finding_id} "
                f"(priority={priority!r}, min={self.min_priority!r})"
            )
            return {"dispatched": False, "reason": "below_threshold", "outcomes": []}

        payload = _build_payload(finding, finding_id)
        alert_record = None
        if self.store:
            try:
                alert_record = self.store.upsert_alert(
                    finding_id=finding_id,
                    source_id=source_id,
                    title=payload.get("summary", "")[:180] or f"Finding #{finding_id}",
                    description=payload.get("summary", ""),
                    severity=_alert_severity(payload.get("priority", "medium")),
                    priority=payload.get("priority", "medium"),
                    confidence=_derive_confidence(finding),
                    dedup_key=_build_dedup_key(payload),
                    rule_name="priority-threshold",
                )
            except Exception as exc:
                logger.warning(f"[AlertRouter] Alert persistence failed for finding #{finding_id}: {exc}")
        results: list[ConnectorRunResult] = []

        for connector in self._connectors:
            if not connector.enabled:
                continue
            try:
                result = connector.send(payload, finding_id)
            except Exception as exc:
                result = ConnectorRunResult(
                    connector.name,
                    "failed",
                    0,
                    error=traceback.format_exception_only(type(exc), exc)[-1].strip(),
                )
            results.append(result)
            self._persist_run(finding_id, alert_record.get("id") if isinstance(alert_record, dict) else None, result, payload)

        active = [r for r in results if r.status not in ("unconfigured", "skipped")]
        if not active:
            logger.warning(
                f"[AlertRouter] Finding #{finding_id} met threshold but no connectors active. "
                "Configure at least one connector channel."
            )
            return {"dispatched": False, "reason": "no_channels_configured", "outcomes": [r.to_dict() for r in results]}

        ok = [r for r in active if r.status == "ok"]
        logger.info(
            f"[AlertRouter] Finding #{finding_id} dispatched: "
            f"{len(ok)}/{len(active)} channels OK"
        )
        return {
            "dispatched": True,
            "alert_id": alert_record.get("id") if isinstance(alert_record, dict) else None,
            "ok_count": len(ok),
            "total_channels": len(active),
            "outcomes": [r.to_dict() for r in results],
        }

    # ── Internal: persist run to DB ───────────────────────────────────────────

    def _persist_run(
        self,
        finding_id: int,
        alert_id: int | None,
        result: ConnectorRunResult,
        payload: dict[str, Any],
    ) -> None:
        if not self.store:
            return
        try:
            self.store.upsert_connector_run({
                "connector_name": result.name,
                "finding_id": finding_id,
                "alert_id": alert_id,
                "trigger_type": "alert" if alert_id else "finding",
                "trigger_id": alert_id or finding_id,
                "status": result.status,
                "duration_ms": result.duration_ms,
                "payload_bytes": result.payload_bytes,
                "error": result.error,
                "run_at": datetime.now(UTC).isoformat(),
            })
        except Exception as exc:
            logger.debug(f"[AlertRouter] Could not persist connector run: {exc}")
