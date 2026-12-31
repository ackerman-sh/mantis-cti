"""
MANTIS-CTI Collection Pipeline (Staged)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Replaces the monolithic collect_source() with an 8-stage pipeline where
every stage is independently fault-isolated, has a timeout, emits a step
event to crawl_job_steps, and creates a durable source_runs record.

Stages:
  1. job_create         — register CrawlJob + SourceRun in DB
  2. fetch              — HTTP/Tor/browser fetch with timeout + retry
  3. safety             — ethics/content filter gate
  4. dedup              — SHA-256 content deduplication
  5. parse              — save CollectedDocument
  6. analysis           — orchestrator → CTIFinding
  7. url_intel          — ingest URLs/onions through hardened writer
  8. export             — dispatch to active connectors

Each stage produces structured output that feeds the next.
A stage failure never crashes the pipeline — it emits a FAILED step event,
updates the source_run, and returns an appropriate result dict.
"""
from __future__ import annotations

import hashlib
import logging
import ssl
import time
from dataclasses import asdict
from typing import Any
from urllib.parse import urljoin, urlparse

import psycopg
import re
from html.parser import HTMLParser
from tenacity import RetryError

from mantis_cti.config import CollectionConfig
from mantis_cti.models import (
    CollectedDocument, CrawlRecord, SeedSource, SourceRecord, UrlIntelRecord
)
from mantis_cti.modules.analysis.metadata import extract_page_metadata
from mantis_cti.modules.analysis.profile import AnalysisProfile
from mantis_cti.modules.analysis.request_response import analyze_crawl_record
from mantis_cti.modules.analysis.safety_filter import safety_filter, detect_language
from mantis_cti.modules.collection.url_intel_writer import ingest_finding_urls
from mantis_cti.modules.ingestion.http import StaticHTTPCollector
from mantis_cti.modules.ingestion.providers import build_fetch_provider
from mantis_cti.orchestrator import process_source
from mantis_cti.storage.postgres import PostgresStore
from mantis_cti.events import PipelineEvent, event_bus

try:
    from playwright.sync_api import Error as PlaywrightError
except ImportError:
    class PlaywrightError(Exception): pass  # type: ignore

logger = logging.getLogger("mantis.collector")

HREF_RE = re.compile(r"""(?:href|src)=["']([^"']+)["']""", re.IGNORECASE)


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in {"a", "area", "link", "iframe", "frame"}:
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(value)


# ── Mode selection ────────────────────────────────────────────────────────────

def select_mode_for_source(source: SourceRecord, config: CollectionConfig | None = None) -> str:
    cfg = config or CollectionConfig.from_env()
    if source.platform_type == "dark_web":
        return cfg.dark_web_mode
    return cfg.surface_mode


# ── Step event emitter ────────────────────────────────────────────────────────

def _step(db: PostgresStore, job_id: int | None, stage: str, status: str,
          duration_ms: int | None = None, error_class: str = "",
          error_msg: str = "", evidence_count: int = 0, extra: dict | None = None) -> None:
    """Emit a step event. Swallows errors so a logging bug never kills a run."""
    extra_payload = dict(extra or {})
    if job_id is not None:
        extra_payload.setdefault("job_id", job_id)
    try:
        source_url = extra_payload.get("source_url")
        source_id = extra_payload.get("source_id")
        run_id = extra_payload.get("run_id")
        transport_mode = extra_payload.get("mode") or extra_payload.get("transport_mode")
        reason = error_msg or extra_payload.get("reason") or extra_payload.get("skip_reason") or ""
        message = (
            f"job #{job_id} {stage} {status}"
            + (f" for {source_url}" if source_url else "")
            + (f": {reason}" if reason else "")
        )
        event_bus.emit_sync(PipelineEvent(
            message=message,
            level="ERROR" if status == "failed" else ("WARNING" if status == "skipped" else "INFO"),
            component="collector",
            run_id=str(run_id) if run_id is not None else None,
            source_id=int(source_id) if source_id is not None else None,
            source_url=str(source_url) if source_url else None,
            stage=stage,
            status=status,
            duration_ms=duration_ms,
            error_class=error_class or None,
            transport_mode=str(transport_mode) if transport_mode else None,
            evidence_count=evidence_count,
            extra=extra_payload,
        ))
    except Exception as exc:
        logger.debug(f"SSE stage event emit failed (non-fatal): {exc}")
    if job_id is None:
        return
    try:
        db.emit_job_step(
            job_id=job_id, stage=stage, status=status,
            duration_ms=duration_ms, error_class=error_class,
            error_msg=error_msg, evidence_count=evidence_count, extra=extra_payload
        )
    except Exception as exc:
        logger.debug(f"Step event emit failed (non-fatal): {exc}")


def _profile_modules(profile: AnalysisProfile) -> list[str]:
    return sorted([key for key, enabled in profile.toggles.items() if enabled])


def _artifact_counts(artifacts: Any) -> dict[str, int]:
    if artifacts is None:
        return {}
    payload = asdict(artifacts) if hasattr(artifacts, "__dataclass_fields__") else dict(artifacts)
    return {
        key: len(value)
        for key, value in payload.items()
        if isinstance(value, list) and len(value) > 0
    }


def _normalize_link(raw: str, base_url: str) -> str | None:
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
        return None
    absolute = urljoin(base_url, raw)
    parsed = urlparse(absolute)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return parsed._replace(fragment="").geturl()


def _extract_html_links(content: str, base_url: str, limit: int | None = None) -> list[str]:
    raw_links: list[str] = []
    parser = _LinkExtractor()
    try:
        parser.feed(content or "")
        raw_links.extend(parser.links)
    except Exception:
        pass
    raw_links.extend(match.group(1) for match in HREF_RE.finditer(content or ""))

    links: list[str] = []
    seen: set[str] = set()
    for raw in raw_links:
        absolute = _normalize_link(raw, base_url)
        if not absolute or absolute in seen:
            continue
        seen.add(absolute)
        links.append(absolute)
        if limit is not None and len(links) >= limit:
            break
    return links


def _scope_rejection_reason(source_url: str, candidate_url: str, profile: AnalysisProfile) -> str:
    source_host = (urlparse(source_url).hostname or "").lower()
    host = (urlparse(candidate_url).hostname or "").lower()
    if not host:
        return "invalid or missing host"
    if profile.scope == "any":
        return ""
    if profile.scope == "same_host":
        return "" if host == source_host else f"not same host: {host} != {source_host}"
    if profile.scope == "same_domain" and source_host:
        source_parts = source_host.split(".")
        host_parts = host.split(".")
        source_domain = ".".join(source_parts[-2:]) if len(source_parts) >= 2 else source_host
        host_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host
        return "" if host_domain == source_domain else f"not same domain: {host_domain} != {source_domain}"
    return ""


def _classify_frontier_urls(
    source_url: str,
    finding: Any,
    profile: AnalysisProfile,
    *,
    extra_urls: list[str] | None = None,
    current_depth: int = 0,
) -> tuple[list[str], list[dict], dict[str, int]]:
    current_url = _normalize_link(source_url, source_url) or source_url.strip()
    candidates = list(getattr(getattr(finding, "artifacts", None), "urls", []) or [])
    candidates.extend(getattr(getattr(finding, "artifacts", None), "onion_links", []) or [])
    candidates.extend(extra_urls or [])

    selected: list[str] = []
    decisions: list[dict] = []
    seen: set[str] = set()

    for raw in candidates:
        normalized = _normalize_link(raw, source_url) or str(raw).strip()
        if not normalized or normalized == current_url or normalized in seen:
            continue
        seen.add(normalized)

        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        reason = _scope_rejection_reason(source_url, normalized, profile)
        status = "in_scope"
        in_scope = not bool(reason)
        if reason:
            status = "out_of_scope"
        elif current_depth >= profile.max_depth:
            status = "depth_blocked"
            reason = "max depth reached"
        else:
            selected.append(normalized)
            status = "queued"
            reason = "selected for next depth"

        decisions.append({
            "url": normalized,
            "host": host,
            "status": status,
            "reason": reason,
            "scope": profile.scope,
            "in_scope": in_scope,
            "current_depth": current_depth,
            "next_depth": current_depth + 1,
            "is_onion": host.endswith(".onion"),
        })

    totals: dict[str, int] = {
        "extracted": len(decisions),
        "queued": len([item for item in decisions if item["status"] == "queued"]),
        "out_of_scope": len([item for item in decisions if item["status"] == "out_of_scope"]),
        "depth_blocked": len([item for item in decisions if item["status"] == "depth_blocked"]),
        "limit_blocked": len([item for item in decisions if item["status"] == "limit_blocked"]),
        "duplicate": len([item for item in decisions if item["status"] == "duplicate"]),
    }
    return selected, decisions, totals


def _aggregate_child_scope_totals(runs: list[dict]) -> dict[str, int]:
    per_url: dict[str, dict[str, Any]] = {}
    for run in runs:
        for decision in run.get("link_decisions") or []:
            url = str(decision.get("url") or "").strip()
            if not url:
                continue
            status = str(decision.get("status") or "unknown")
            state = per_url.setdefault(url, {
                "in_scope": False,
                "out_of_scope": False,
                "queued": False,
                "depth_blocked": False,
                "limit_blocked": False,
                "duplicate": False,
            })
            if decision.get("in_scope") is True or status != "out_of_scope":
                state["in_scope"] = True
            if status == "out_of_scope":
                state["out_of_scope"] = True
            if status == "queued":
                state["queued"] = True
            if status == "depth_blocked":
                state["depth_blocked"] = True
            if status == "limit_blocked":
                state["limit_blocked"] = True
            if status == "duplicate":
                state["duplicate"] = True
    return {
        "total": len(per_url),
        "in_scope": len([item for item in per_url.values() if item["in_scope"]]),
        "out_of_scope": len([item for item in per_url.values() if item["out_of_scope"] and not item["in_scope"]]),
        "queued": len([item for item in per_url.values() if item["queued"]]),
        "depth_blocked": len([item for item in per_url.values() if item["depth_blocked"]]),
        "limit_blocked": len([item for item in per_url.values() if item["limit_blocked"]]),
        "duplicate": len([item for item in per_url.values() if item["duplicate"]]),
    }


def _recalculate_link_totals(decisions: list[dict]) -> dict[str, int]:
    return {
        "extracted": len(decisions),
        "queued": len([item for item in decisions if item.get("status") == "queued"]),
        "out_of_scope": len([item for item in decisions if item.get("status") == "out_of_scope"]),
        "depth_blocked": len([item for item in decisions if item.get("status") == "depth_blocked"]),
        "limit_blocked": len([item for item in decisions if item.get("status") == "limit_blocked"]),
        "duplicate": len([item for item in decisions if item.get("status") == "duplicate"]),
    }


def _finding_result(finding_id: int | None, finding: Any) -> dict:
    if not finding:
        return {}
    return {
        "id": finding_id,
        "summary": str(finding.summary),
        "priority": finding.assessment.priority,
        "score": finding.assessment.score,
        "reasons": list(finding.assessment.reasons),
        "analysis_mode": finding.analysis_mode,
        "artifact_counts": _artifact_counts(finding.artifacts),
        "mapping_count": len(finding.mappings or []),
        "mappings": [asdict(item) for item in (finding.mappings or [])[:20]],
        "analysis_outputs": getattr(finding, "analysis_outputs", {}) or {},
    }


def _skip_step(
    db: PostgresStore,
    job_id: int | None,
    stage: str,
    reason: str,
    *,
    source: SourceRecord,
    run_id: int | None,
    depth: int,
    extra: dict | None = None,
) -> None:
    payload = {
        "source_id": source.id,
        "source_url": source.url,
        "run_id": run_id,
        "depth": depth,
        "reason": reason,
        **(extra or {}),
    }
    _step(db, job_id, stage, "skipped", error_msg=reason, extra=payload)


# ── Source health updater ─────────────────────────────────────────────────────

def _update_health(db: PostgresStore, source: SourceRecord, status: str,
                   http_status: int | None = None, duration_ms: int | None = None,
                   error_msg: str = "") -> None:
    """Update source_health after a run. Best-effort — never raises."""
    if not source.id:
        return
    try:
        is_success = status in ("ok", "duplicate")
        updates: dict[str, Any] = {
            "last_run_at": "NOW()",   # will be substituted by upsert raw SQL
            "total_runs": None,       # incremented in upsert
        }
        if http_status:
            updates["last_http_status"] = http_status
        if duration_ms:
            updates["avg_latency_ms"] = duration_ms
        if is_success:
            updates["fetch_health"] = "healthy"
            updates["parse_health"] = "healthy"
            updates["consecutive_failures"] = 0
            updates["total_successes"] = None  # incremented in SQL
            updates["last_successful_evidence_at"] = "NOW()"
        else:
            updates["fetch_health"] = "degraded" if status == "error" else "unknown"
            updates["last_error_msg"] = error_msg[:500] if error_msg else ""
        # Use raw SQL increment instead of Python-side calc for thread safety
        _increment_health_counters(db, source.id, is_success, updates)
    except Exception as exc:
        logger.debug(f"Health update failed (non-fatal): {exc}")


def _increment_health_counters(db: PostgresStore, source_id: int,
                                is_success: bool, updates: dict) -> None:
    """Atomically increment run/success counters in source_health."""
    try:
        with db.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO source_health (source_id, total_runs, total_successes,
                          consecutive_failures, last_run_at)
                       VALUES (%s, 1, %s, %s, NOW())
                       ON CONFLICT (source_id) DO UPDATE SET
                           total_runs = source_health.total_runs + 1,
                           total_successes = source_health.total_successes + %s,
                           consecutive_failures = CASE WHEN %s THEN 0
                               ELSE source_health.consecutive_failures + 1 END,
                           last_run_at = NOW(),
                           updated_at = NOW()""",
                    (source_id,
                     1 if is_success else 0,
                     0 if is_success else 1,
                     1 if is_success else 0,
                     is_success)
                )
            conn.commit()
    except Exception:
        pass


# ── Stage 1: Stage builder ────────────────────────────────────────────────────

def _stage_timer():
    """Return a callable that returns elapsed ms since creation."""
    start = time.perf_counter()
    return lambda: int((time.perf_counter() - start) * 1000)


# ── Main staged pipeline ──────────────────────────────────────────────────────

def collect_source(
    source: SourceRecord,
    store: PostgresStore | None = None,
    job_id: int | None = None,
    mode: str | None = None,
    analysis_profile: AnalysisProfile | dict | None = None,
    current_depth: int = 0,
    discovered_from: str = "",
) -> dict:
    """
    Execute the full 8-stage collection pipeline for a single source.

    Always creates a durable source_run record — even if fetch fails.
    Every stage emits a step event to crawl_job_steps.
    Returns a structured result dict consumed by the scheduler and API.
    """
    db = store or PostgresStore()
    effective_mode = mode or select_mode_for_source(source)
    profile = AnalysisProfile.from_value(analysis_profile)
    run_started = time.perf_counter()

    # Force Tor for .onion URLs regardless of mode setting
    if ".onion" in source.url and effective_mode == "direct":
        effective_mode = "tor_daemon"

    # ── Stage 1: Create durable source_run ───────────────────────────────────
    run_id: int | None = None
    try:
        run_id = db.create_source_run(
            source_id=source.id,
            source_url=source.url,
            job_id=job_id,
            transport_mode=effective_mode,
            profile=profile.to_dict(),
        )
    except Exception as exc:
        logger.error(f"Failed to create source_run for {source.url}: {exc}")

    _step(db, job_id, "init", "succeeded",
          extra={
              "run_id": run_id,
              "source_id": source.id,
              "source_url": source.url,
              "mode": effective_mode,
              "depth": current_depth,
              "discovered_from": discovered_from,
              "profile": profile.to_dict(),
              "selected_modules": _profile_modules(profile),
          })

    # ── Stage 2: Fetch ────────────────────────────────────────────────────────
    t = _stage_timer()
    raw_artifact = None
    crawl_record = None
    error_class = ""
    error_msg_str = ""

    try:
        from mantis_cti.modules.ingestion.browser import BrowserCollector
        provider = build_fetch_provider(effective_mode)
        if source.capture_method == "dynamic_browser":
            collector = BrowserCollector(provider=provider)
        else:
            collector = StaticHTTPCollector(provider=provider)
        seed = SeedSource(
            url=source.url,
            platform_type=source.platform_type,
            capture_method=source.capture_method,
            tags=source.tags,
        )
        raw_artifact, crawl_record = collector.collect(seed)
        crawl_record.source_id = source.id
        fetch_ms = t()
        _step(db, job_id, "fetch", "succeeded", duration_ms=fetch_ms,
              extra={
                  "run_id": run_id,
                  "source_id": source.id,
                  "source_url": source.url,
                  "depth": current_depth,
                  "http_status": crawl_record.status_code,
                  "final_url": crawl_record.final_url,
                  "content_type": crawl_record.content_type,
                  "content_bytes": len(raw_artifact.content.encode("utf-8", errors="ignore")),
                  "mode": effective_mode,
              })
    except (TimeoutError, ConnectionError, RetryError) as exc:
        error_class, error_msg_str = "NetworkFault", str(exc)
        logger.error(f"[fetch] NetworkFault {source.url}: {exc}")
    except PlaywrightError as exc:
        error_class, error_msg_str = "BrowserFault", str(exc)
        logger.error(f"[fetch] BrowserFault {source.url}: {exc}")
    except Exception as exc:
        error_class, error_msg_str = "UnknownFault", str(exc)
        logger.error(f"[fetch] UnknownFault {source.url}: {exc}")

    if error_class:
        _step(db, job_id, "fetch", "failed", duration_ms=t(),
              error_class=error_class, error_msg=error_msg_str,
              extra={
                  "run_id": run_id,
                  "source_id": source.id,
                  "source_url": source.url,
                  "depth": current_depth,
                  "mode": effective_mode,
              })
        for stage in ("safety", "dedup", "parse", "analysis", "url_intel", "frontier", "export"):
            _skip_step(db, job_id, stage, "fetch failed", source=source, run_id=run_id, depth=current_depth)
        # Persist error crawl record
        error_record = CrawlRecord(
            source_id=source.id, url=source.url, final_url=source.url,
            status_code=0, content_type="fetch/error",
            headers={"error": error_msg_str, "error_class": error_class,
                     "provider_mode": effective_mode},
        )
        crawl_id: int | None = None
        try:
            crawl_id = db.save_crawl_record(error_record)
        except Exception:
            pass
        if run_id:
            db.finish_source_run(run_id, "failed", error_class=error_class,
                                 error_msg=error_msg_str, duration_ms=t())
        _update_health(db, source, "error", error_msg=error_msg_str)
        return {
            "source_id": source.id, "source_url": source.url, "mode": effective_mode,
            "run_id": run_id, "crawl_record_id": crawl_id, "status": "error",
            "error_class": error_class, "error_msg": error_msg_str, "finding_id": None,
            "depth": current_depth, "discovered_from": discovered_from,
        }

    # ── Stage 3: Safety filter ────────────────────────────────────────────────
    t_safety = _stage_timer()
    rr_analysis = analyze_crawl_record(crawl_record)
    page_metadata = extract_page_metadata(raw_artifact.content, raw_artifact.content_type)
    page_links = _extract_html_links(raw_artifact.content, crawl_record.final_url)
    detected_lang = detect_language(raw_artifact.content)
    page_metadata["detected_language"] = detected_lang
    if page_links:
        page_metadata["links"] = page_links[:100]
    crawl_record.headers.update({
        "x-mantis-provider-mode": effective_mode,
        "x-mantis-signals": ",".join(rr_analysis["signals"]),
        "x-mantis-page-title": page_metadata.get("title", ""),
    })
    crawl_id = db.save_crawl_record(crawl_record)

    # Sanitize NUL bytes — PostgreSQL TEXT cannot contain 0x00
    clean_content = raw_artifact.content.replace("\x00", "")
    raw_artifact.content = clean_content

    is_safe = safety_filter(clean_content)
    _step(db, job_id, "safety", "succeeded" if is_safe else "failed",
          duration_ms=t_safety(), extra={
              "run_id": run_id,
              "source_id": source.id,
              "source_url": source.url,
              "depth": current_depth,
              "is_safe": is_safe,
              "detected_language": detected_lang,
              "signals": rr_analysis["signals"],
              "title": page_metadata.get("title", ""),
              "links_found": len(page_links),
          })

    if not is_safe:
        document_id = db.save_document(CollectedDocument(
            source_id=source.id, source_url=source.url,
            final_url=crawl_record.final_url, content_type=crawl_record.content_type,
            content_hash="BLOCKED", title="[BLOCKED BY ETHICS FILTER]",
            body_excerpt="Content blocked and purged.",
            metadata=page_metadata, request_analysis=rr_analysis,
        ))
        if run_id:
            db.finish_source_run(run_id, "blocked", http_status=crawl_record.status_code,
                                 content_type=crawl_record.content_type,
                                 document_id=document_id)
        for stage in ("dedup", "analysis", "url_intel", "frontier", "export"):
            _skip_step(db, job_id, stage, "blocked by safety filter", source=source, run_id=run_id, depth=current_depth)
        _update_health(db, source, "blocked")
        return {
            "source_id": source.id, "source_url": source.url, "mode": effective_mode,
            "run_id": run_id, "crawl_record_id": crawl_id, "document_id": document_id,
            "finding_id": None, "status": "blocked_by_ethics", "score": 0,
            "depth": current_depth, "discovered_from": discovered_from,
            "signals": rr_analysis["signals"],
        }

    # ── Stage 4: Deduplication ────────────────────────────────────────────────
    content_hash = hashlib.sha256(clean_content.encode("utf-8", errors="ignore")).hexdigest()
    is_duplicate = db.is_duplicate_hash(source.url, content_hash)
    _step(db, job_id, "dedup", "skipped" if is_duplicate else "succeeded",
          error_msg="duplicate content hash; analysis is intentionally skipped" if is_duplicate else "",
          extra={
              "run_id": run_id,
              "source_id": source.id,
              "source_url": source.url,
              "depth": current_depth,
              "is_duplicate": is_duplicate,
              "content_hash": content_hash[:16] + "…",
              "reason": "same source URL and content hash already exists" if is_duplicate else "",
          })

    # ── Stage 5: Parse / save document ───────────────────────────────────────
    t_parse = _stage_timer()
    document_id: int | None = None
    try:
        document_id = db.save_document(CollectedDocument(
            source_id=source.id, source_url=source.url,
            final_url=crawl_record.final_url, content_type=crawl_record.content_type,
            content_hash=content_hash, title=page_metadata.get("title", ""),
            body_excerpt=clean_content[:2000], metadata=page_metadata,
            request_analysis=rr_analysis,
        ))
        _step(db, job_id, "parse", "succeeded", duration_ms=t_parse(),
              extra={
                  "run_id": run_id,
                  "source_id": source.id,
                  "source_url": source.url,
                  "depth": current_depth,
                  "document_id": document_id,
                  "title": page_metadata.get("title", ""),
                  "body_excerpt": clean_content[:280],
                  "content_type": crawl_record.content_type,
              })
    except Exception as exc:
        _step(db, job_id, "parse", "failed", duration_ms=t_parse(),
              error_class="ParseError", error_msg=str(exc),
              extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth})
        logger.error(f"[parse] Failed to save document for {source.url}: {exc}")

    finding_id: int | None = None
    priority = "skipped"
    score = 0

    if is_duplicate:
        duplicate_frontier, duplicate_link_decisions, duplicate_link_totals = _classify_frontier_urls(
            source.url,
            None,
            profile,
            extra_urls=page_links,
            current_depth=current_depth,
        )
        for stage in ("analysis", "url_intel", "frontier", "export"):
            _skip_step(
                db, job_id, stage,
                "duplicate content hash; previously parsed document is reused",
                source=source, run_id=run_id, depth=current_depth,
                extra={
                    "document_id": document_id,
                    "content_hash": content_hash[:16] + "…",
                    "link_totals": duplicate_link_totals,
                    "link_decisions": duplicate_link_decisions[:100],
                },
            )
        if run_id:
            db.finish_source_run(run_id, "duplicate", http_status=crawl_record.status_code,
                                 content_type=crawl_record.content_type,
                                 content_hash=content_hash, document_id=document_id)
        _update_health(db, source, "duplicate", http_status=crawl_record.status_code)
        return {
            "source_id": source.id, "source_url": source.url, "mode": effective_mode,
            "run_id": run_id, "crawl_record_id": crawl_id, "document_id": document_id,
            "finding_id": None, "status": "duplicate", "score": 0,
            "signals": rr_analysis["signals"], "depth": current_depth,
            "discovered_from": discovered_from, "frontier_urls": duplicate_frontier,
            "link_decisions": duplicate_link_decisions,
            "link_totals": duplicate_link_totals,
            "skip_reason": "duplicate content hash",
        }

    # ── Stage 6: Analysis (orchestrator) ─────────────────────────────────────
    t_analysis = _stage_timer()
    finding = None
    try:
        finding = process_source(
            seed,
            clean_content,
            metadata={"status_code": crawl_record.status_code,
                      "request_analysis": rr_analysis, "page_metadata": page_metadata},
            source_id=source.id,
            analysis_profile=profile,
        )
        finding.provenance_run_id = run_id
        finding.document_id = document_id
        finding_id = db.save_finding(finding)
        priority = finding.assessment.priority
        score = finding.assessment.score

        _step(db, job_id, "analysis", "succeeded", duration_ms=t_analysis(),
              evidence_count=score,
              extra={"priority": priority, "score": score, "finding_id": finding_id,
                     "mappings": len(finding.mappings),
                     "run_id": run_id,
                     "source_id": source.id,
                     "source_url": source.url,
                     "depth": current_depth,
                     "summary": str(finding.summary)[:500],
                     "artifact_counts": _artifact_counts(finding.artifacts),
                     "analysis_mode": finding.analysis_mode})
    except Exception as exc:
        _step(db, job_id, "analysis", "failed", duration_ms=t_analysis(),
              error_class="AnalysisError", error_msg=str(exc),
              extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth})
        logger.error(f"[analysis] Failed for {source.url}: {exc}")

    frontier_urls: list[str] = []
    link_decisions: list[dict] = []
    link_totals: dict[str, int] = {}

    # ── Stage 7: URL intel ingestion ──────────────────────────────────────────
    if finding:
        t_intel = _stage_timer()
        try:
            intel_counts = ingest_finding_urls(
                finding, finding_id=finding_id, platform_type=source.platform_type
            )
            _step(db, job_id, "url_intel", "succeeded", duration_ms=t_intel(),
                  evidence_count=intel_counts.get("saved", 0),
                  extra={
                      **intel_counts,
                      "run_id": run_id,
                      "source_id": source.id,
                      "source_url": source.url,
                      "depth": current_depth,
                  })
        except Exception as exc:
            _step(db, job_id, "url_intel", "failed", duration_ms=t_intel(),
                  error_class="UrlIntelError", error_msg=str(exc),
                  extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth})
            logger.error(f"[url_intel] Failed for {source.url}: {exc}")

        frontier_urls, link_decisions, link_totals = _classify_frontier_urls(
            source.url,
            finding,
            profile,
            extra_urls=page_links,
            current_depth=current_depth,
        )

        if profile.max_depth > current_depth:
            try:
                enqueued = db.enqueue_frontier_urls(
                    source.id,
                    frontier_urls,
                    depth=current_depth + 1,
                    discovered_from=source.url,
                    relevance_score=max(0.0, min(1.0, score / 10)),
                )
                _step(db, job_id, "frontier", "succeeded" if enqueued else "skipped",
                      error_msg="" if enqueued else "no in-scope child URLs discovered or all were already queued",
                      evidence_count=enqueued,
                      extra={
                          "run_id": run_id,
                          "source_id": source.id,
                          "source_url": source.url,
                          "depth": current_depth,
                          "next_depth": current_depth + 1,
                          "max_depth": profile.max_depth,
                          "queued": enqueued,
                          "candidates": len(frontier_urls),
                          "scope": profile.scope,
                          "link_totals": link_totals,
                          "link_decisions": link_decisions[:100],
                          "frontier_urls": frontier_urls[:50],
                          "reason": "" if enqueued else "no in-scope child URLs discovered or all were already queued",
                      })
            except Exception as exc:
                _step(db, job_id, "frontier", "failed",
                      error_class="FrontierError", error_msg=str(exc),
                      extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth})
        else:
            reason = "manual depth is 0" if profile.max_depth == 0 else "max depth reached for this URL"
            _skip_step(
                db, job_id, "frontier", reason,
                source=source, run_id=run_id, depth=current_depth,
                extra={
                    "max_depth": profile.max_depth,
                    "scope": profile.scope,
                    "link_totals": link_totals,
                    "link_decisions": link_decisions[:100],
                },
            )

        # Auto-discover new onion seeds (disabled by default, never block)
        if source.id is not None:
            try:
                for onion_url in finding.artifacts.onion_links:
                    db.add_source(SourceRecord(
                        id=None, url=onion_url, platform_type="dark_web",
                        capture_method="auto_discovery", tags=("auto_discovered",),
                        description=f"Auto-discovered via {source.url}",
                        trusted=False, enabled=False,
                    ))
            except Exception:
                pass

    # ── Stage 8: Export / connector dispatch ─────────────────────────────────
    if finding and finding_id:
        t_export = _stage_timer()
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            AlertRouter(store=db).dispatch(finding, finding_id, source_id=source.id)
            _step(db, job_id, "export", "succeeded", duration_ms=t_export(),
                  extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth,
                         "finding_id": finding_id})
        except Exception as exc:
            _step(db, job_id, "export", "failed", duration_ms=t_export(),
                  error_class="ExportError", error_msg=str(exc),
                  extra={"run_id": run_id, "source_id": source.id, "source_url": source.url, "depth": current_depth})
    else:
        frontier_urls, link_decisions, link_totals = _classify_frontier_urls(
            source.url,
            None,
            profile,
            extra_urls=page_links,
            current_depth=current_depth,
        )
        _skip_step(
            db, job_id, "url_intel", "no finding was produced",
            source=source, run_id=run_id, depth=current_depth,
            extra={"link_totals": link_totals, "link_decisions": link_decisions[:100]},
        )
        _skip_step(
            db, job_id, "frontier", "no finding was produced",
            source=source, run_id=run_id, depth=current_depth,
            extra={
                "max_depth": profile.max_depth,
                "scope": profile.scope,
                "link_totals": link_totals,
                "link_decisions": link_decisions[:100],
            },
        )
        _skip_step(
            db, job_id, "export", "no finding was produced",
            source=source, run_id=run_id, depth=current_depth,
        )

    # ── Finalize source_run ───────────────────────────────────────────────────
    total_ms = int((time.perf_counter() - run_started) * 1000)
    if run_id:
        db.finish_source_run(
            run_id, "ok" if finding_id else "no_finding",
            http_status=crawl_record.status_code,
            content_type=crawl_record.content_type,
            content_hash=content_hash, document_id=document_id,
            finding_id=finding_id, duration_ms=total_ms, evidence_count=score,
        )
    _update_health(db, source, "ok", http_status=crawl_record.status_code)

    return {
        "source_id": source.id, "source_url": source.url, "mode": effective_mode,
        "run_id": run_id, "crawl_record_id": crawl_id, "document_id": document_id,
        "finding_id": finding_id, "status": "ok", "priority": priority, "score": score,
        "signals": rr_analysis["signals"], "profile": profile.to_dict(),
        "depth": current_depth, "discovered_from": discovered_from,
        "duration_ms": total_ms, "frontier_urls": frontier_urls,
        "link_decisions": link_decisions,
        "link_totals": link_totals,
        "artifact_counts": _artifact_counts(finding.artifacts) if finding else {},
        "finding": _finding_result(finding_id, finding),
    }


def _select_frontier_urls(
    source_url: str,
    finding,
    profile: AnalysisProfile,
    extra_urls: list[str] | None = None,
) -> list[str]:
    """Choose child URLs for depth-managed crawl frontier."""
    candidates = list(getattr(finding.artifacts, "urls", []) or [])
    candidates.extend(getattr(finding.artifacts, "onion_links", []) or [])
    candidates.extend(extra_urls or [])
    if not candidates:
        return []

    source_host = (urlparse(source_url).hostname or "").lower()
    selected: list[str] = []
    for url in candidates:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if profile.scope == "same_host" and host != source_host:
            continue
        if profile.scope == "same_domain" and source_host:
            source_parts = source_host.split(".")
            host_parts = host.split(".")
            source_domain = ".".join(source_parts[-2:]) if len(source_parts) >= 2 else source_host
            host_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host
            if host_domain != source_domain:
                continue
        selected.append(url)
    return selected


def _platform_for_url(url: str, fallback: str = "surface_web") -> str:
    host = (urlparse(url).hostname or "").lower()
    if host.endswith(".onion"):
        return "dark_web"
    return fallback or "surface_web"


def _aggregate_tree_result(
    root: SourceRecord,
    mode: str,
    profile: AnalysisProfile,
    runs: list[dict],
) -> dict:
    findings = [run.get("finding") for run in runs if run.get("finding")]
    failures = [run for run in runs if run.get("status") in ("error", "blocked_by_ethics")]
    duplicates = [run for run in runs if run.get("status") == "duplicate"]
    discovered = sorted({url for run in runs for url in (run.get("frontier_urls") or [])})
    child_scope_totals = _aggregate_child_scope_totals(runs)
    link_totals = {
        "extracted": sum(int((run.get("link_totals") or {}).get("extracted") or 0) for run in runs),
        "queued": sum(int((run.get("link_totals") or {}).get("queued") or 0) for run in runs),
        "out_of_scope": sum(int((run.get("link_totals") or {}).get("out_of_scope") or 0) for run in runs),
        "depth_blocked": sum(int((run.get("link_totals") or {}).get("depth_blocked") or 0) for run in runs),
        "limit_blocked": sum(int((run.get("link_totals") or {}).get("limit_blocked") or 0) for run in runs),
        "duplicate": sum(int((run.get("link_totals") or {}).get("duplicate") or 0) for run in runs),
    }
    totals = {
        "urls_processed": len(runs),
        "findings_created": len([f for f in findings if f.get("id")]),
        "documents_saved": len([run for run in runs if run.get("document_id")]),
        "duplicate_urls": len(duplicates),
        "failed_urls": len(failures),
        "frontier_urls_discovered": len(discovered),
        "child_urls_total": child_scope_totals["total"],
        "child_urls_in_scope": child_scope_totals["in_scope"],
        "child_urls_out_of_scope": child_scope_totals["out_of_scope"],
        "child_urls_queued": child_scope_totals["queued"],
        "child_urls_depth_blocked": child_scope_totals["depth_blocked"],
        "child_urls_limit_blocked": child_scope_totals["limit_blocked"],
        "child_urls_duplicate": child_scope_totals["duplicate"],
        "links_extracted": link_totals["extracted"],
        "links_queued": link_totals["queued"],
        "links_out_of_scope": link_totals["out_of_scope"],
        "links_depth_blocked": link_totals["depth_blocked"],
        "links_limit_blocked": link_totals["limit_blocked"],
        "links_duplicate": link_totals["duplicate"],
        "max_depth": profile.max_depth,
        "scope": profile.scope,
        "max_total_urls": profile.max_total_urls,
    }
    if not runs:
        status = "running"
    elif len(failures) == len(runs):
        status = "error"
    elif failures:
        status = "partial"
    else:
        status = "ok"
    summary_bits = [
        f"Processed {totals['urls_processed']} URL(s)",
        f"created {totals['findings_created']} finding(s)",
        f"saved {totals['documents_saved']} document(s)",
        f"discovered {totals['child_urls_total']} child URL(s)",
        f"{totals['child_urls_in_scope']} in scope",
        f"{totals['child_urls_out_of_scope']} out of scope",
    ]
    if totals["child_urls_depth_blocked"]:
        summary_bits.append(f"{totals['child_urls_depth_blocked']} depth blocked")
    if totals["child_urls_duplicate"]:
        summary_bits.append(f"{totals['child_urls_duplicate']} duplicate child URL(s)")
    if totals["duplicate_urls"]:
        summary_bits.append(f"skipped {totals['duplicate_urls']} duplicate URL(s)")
    if totals["failed_urls"]:
        summary_bits.append(f"{totals['failed_urls']} URL(s) failed")
    return {
        "source_id": root.id,
        "source_url": root.url,
        "mode": mode,
        "status": status,
        "profile": profile.to_dict(),
        "selected_modules": _profile_modules(profile),
        "totals": totals,
        "runs": runs,
        "findings": findings,
        "frontier_urls": discovered[:200],
        "finding_id": next((f.get("id") for f in findings if f.get("id")), None),
        "unified_summary": "; ".join(summary_bits) + ".",
    }


def collect_source_tree(
    source: SourceRecord,
    store: PostgresStore | None = None,
    job_id: int | None = None,
    mode: str | None = None,
    analysis_profile: AnalysisProfile | dict | None = None,
) -> dict:
    """
    Execute a manual crawl as one job with one or more URL runs.

    Depth 0 analyzes only the submitted URL. Depth >0 analyzes every
    in-scope frontier URL until depth is reached or max_total_urls is hit.
    """
    db = store or PostgresStore()
    profile = AnalysisProfile.from_value(analysis_profile)
    effective_mode = mode or select_mode_for_source(source)
    queue: list[tuple[SourceRecord, int, str]] = [(source, 0, "")]
    visited: set[str] = set()
    queued: set[str] = {source.url.strip()}
    runs: list[dict] = []

    def _persist_partial() -> None:
        if not job_id:
            return
        try:
            db.update_crawl_job_result(job_id, _aggregate_tree_result(source, effective_mode, profile, runs))
        except Exception as exc:
            logger.debug(f"Partial crawl result update failed (non-fatal): {exc}")

    event_bus.emit_sync(PipelineEvent(
        message=(
            f"job #{job_id} started manual crawl for {source.url} "
            f"(depth={profile.max_depth}, scope={profile.scope}, max_urls={profile.max_total_urls})"
        ),
        component="collector",
        source_id=source.id,
        source_url=source.url,
        status="running",
        transport_mode=effective_mode,
        extra={"job_id": job_id, "profile": profile.to_dict(), "selected_modules": _profile_modules(profile)},
    ))
    _persist_partial()

    while queue and len(runs) < profile.max_total_urls:
        current, depth, parent_url = queue.pop(0)
        normalized_url = current.url.strip()
        queued.discard(normalized_url)
        if normalized_url in visited:
            continue
        visited.add(normalized_url)

        run = collect_source(
            current,
            store=db,
            job_id=job_id,
            mode=mode,
            analysis_profile=profile,
            current_depth=depth,
            discovered_from=parent_url,
        )
        runs.append(run)

        if depth >= profile.max_depth:
            _persist_partial()
            continue
        if run.get("status") not in ("ok", "partial"):
            _persist_partial()
            continue

        child_urls = run.get("frontier_urls") or []
        accepted_children: list[str] = []
        blocked_by_limit = 0
        for child_url in child_urls:
            if child_url in visited or child_url in queued:
                for decision in run.get("link_decisions") or []:
                    if decision.get("url") == child_url and decision.get("status") == "queued":
                        decision["status"] = "duplicate"
                        decision["reason"] = "already visited or already queued"
                continue
            if len(runs) + len(queue) >= profile.max_total_urls:
                blocked_by_limit += 1
                for decision in run.get("link_decisions") or []:
                    if decision.get("url") == child_url and decision.get("status") == "queued":
                        decision["status"] = "limit_blocked"
                        decision["reason"] = f"max crawl URL limit reached ({profile.max_total_urls})"
                continue
            try:
                child = SourceRecord(
                    id=None,
                    url=child_url,
                    platform_type=_platform_for_url(child_url, current.platform_type),
                    capture_method=current.capture_method,
                    tags=tuple(sorted(set(tuple(current.tags) + ("frontier_child",)))),
                    description=f"Discovered during crawl job {job_id} from {current.url}",
                    trusted=False,
                    enabled=False,
                )
                if current.id is not None:
                    child_id = db.add_source(child)
                    persisted = db.get_source(child_id)
                    if persisted:
                        child = persisted
                queue.append((child, depth + 1, current.url))
                queued.add(child.url.strip())
                accepted_children.append(child.url)
            except Exception as exc:
                logger.warning(f"Failed to register frontier child {child_url}: {exc}")
        if len(accepted_children) != len(child_urls) or blocked_by_limit:
            run["frontier_urls"] = accepted_children
            run["link_totals"] = _recalculate_link_totals(run.get("link_decisions") or [])
        if blocked_by_limit:
            _step(db, job_id, "frontier_limit", "skipped",
                  error_msg=f"max crawl URL limit reached ({profile.max_total_urls})",
                  evidence_count=blocked_by_limit,
                  extra={
                      "source_id": current.id,
                      "source_url": current.url,
                      "depth": depth,
                      "blocked": blocked_by_limit,
                      "max_total_urls": profile.max_total_urls,
                  })
        _persist_partial()

    result = _aggregate_tree_result(source, effective_mode, profile, runs)
    event_bus.emit_sync(PipelineEvent(
        message=f"job #{job_id} completed: {result['unified_summary']}",
        component="collector",
        source_id=source.id,
        source_url=source.url,
        status=result["status"],
        transport_mode=effective_mode,
        evidence_count=result["totals"]["findings_created"],
        extra={"job_id": job_id, "totals": result["totals"]},
    ))
    return result


# ── Batch collection ──────────────────────────────────────────────────────────

def collect_enabled_sources(store: PostgresStore | None = None) -> list[dict]:
    from mantis_cti.scheduler import run_once

    db = store or PostgresStore()
    result = run_once(db)
    return result.get("results", [])
