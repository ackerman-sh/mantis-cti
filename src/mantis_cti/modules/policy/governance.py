"""
MANTIS-CTI Governance Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
TLP enforcement, data retention, redaction, analyst review gate,
and audit event writes for production compliance.

Usage
-----
from mantis_cti.modules.policy.governance import GovernanceEngine

engine = GovernanceEngine(store=_db())
tlp    = engine.assign_tlp(source)          # e.g. TLPLevel.AMBER
needs_review = engine.check_review_gate(finding)
safe_finding = engine.apply_redaction(finding_dict, analyst_tlp=TLPLevel.GREEN)
engine.write_audit("finding_created", {"finding_id": 42, "score": 8})
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

logger = logging.getLogger("mantis.governance")


# ── TLP Levels ────────────────────────────────────────────────────────────────

class TLPLevel(str, Enum):
    """
    FIRST Traffic Light Protocol levels.
    Int value used for comparison (higher = more restricted).
    """
    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    RED   = "TLP:RED"

    @property
    def rank(self) -> int:
        return {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:RED": 3}[self.value]

    def __lt__(self, other: "TLPLevel") -> bool:
        return self.rank < other.rank

    def __le__(self, other: "TLPLevel") -> bool:
        return self.rank <= other.rank

    def __gt__(self, other: "TLPLevel") -> bool:
        return self.rank > other.rank

    def __ge__(self, other: "TLPLevel") -> bool:
        return self.rank >= other.rank


# ── Policy dataclass ──────────────────────────────────────────────────────────

@dataclass
class GovernancePolicy:
    """
    Per-source-type governance rules.

    Fields
    ------
    source_type              e.g. "dark_web", "surface_web", "paste_site", "feed"
    tlp_level                Default TLP for this source type
    retention_days           How long findings from this source are kept (0 = forever)
    require_review_score     Findings at or above this score need analyst review
    redact_raw_above_tlp     Redact raw_text in API responses when TLP > this level
    """
    source_type:           str
    tlp_level:             TLPLevel = TLPLevel.AMBER
    retention_days:        int = 90
    require_review_score:  int = 7
    redact_raw_above_tlp:  TLPLevel = TLPLevel.AMBER

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type,
            "tlp_level": self.tlp_level.value,
            "retention_days": self.retention_days,
            "require_review_score": self.require_review_score,
            "redact_raw_above_tlp": self.redact_raw_above_tlp.value,
        }


# ── Default policy table ──────────────────────────────────────────────────────

DEFAULT_POLICIES: dict[str, GovernancePolicy] = {
    "dark_web": GovernancePolicy(
        source_type="dark_web",
        tlp_level=TLPLevel.AMBER,
        retention_days=180,
        require_review_score=6,
        redact_raw_above_tlp=TLPLevel.AMBER,
    ),
    "surface_web": GovernancePolicy(
        source_type="surface_web",
        tlp_level=TLPLevel.GREEN,
        retention_days=90,
        require_review_score=8,
        redact_raw_above_tlp=TLPLevel.RED,  # surface findings retain raw by default
    ),
    "paste_site": GovernancePolicy(
        source_type="paste_site",
        tlp_level=TLPLevel.AMBER,
        retention_days=60,
        require_review_score=5,
        redact_raw_above_tlp=TLPLevel.AMBER,
    ),
    "feed": GovernancePolicy(
        source_type="feed",
        tlp_level=TLPLevel.GREEN,
        retention_days=30,
        require_review_score=9,
        redact_raw_above_tlp=TLPLevel.RED,
    ),
    "unknown": GovernancePolicy(
        source_type="unknown",
        tlp_level=TLPLevel.AMBER,
        retention_days=90,
        require_review_score=7,
        redact_raw_above_tlp=TLPLevel.AMBER,
    ),
}


# ── Governance Engine ─────────────────────────────────────────────────────────

class GovernanceEngine:
    """
    Applies TLP enforcement, retention, redaction, and audit logging.
    Stateless if store=None; stateful (audit writes) with a live store.
    """

    def __init__(
        self,
        store: Any = None,
        custom_policies: dict[str, GovernancePolicy] | None = None,
    ) -> None:
        self.store = store
        self._policies: dict[str, GovernancePolicy] = {
            **DEFAULT_POLICIES,
            **(custom_policies or {}),
        }

    def get_policy(self, source_type: str) -> GovernancePolicy:
        """Return the policy for a source type, defaulting to 'unknown'."""
        return self._policies.get(source_type, self._policies["unknown"])

    def assign_tlp(self, source: Any) -> TLPLevel:
        """
        Assign a TLP level to a source/finding based on source type.

        Parameters
        ----------
        source : SourceRecord | dict
            Must have a ``platform_type`` or ``source_type`` attribute.
        """
        if isinstance(source, dict):
            stype = source.get("platform_type") or source.get("source_type") or "unknown"
        else:
            stype = (
                getattr(source, "platform_type", None)
                or getattr(source, "source_type", None)
                or "unknown"
            )
        policy = self.get_policy(stype)
        return policy.tlp_level

    def check_review_gate(self, finding: Any) -> bool:
        """
        Return True if the finding requires analyst review.
        Resolves the source type from finding and applies the appropriate threshold.
        """
        if isinstance(finding, dict):
            score = finding.get("score", 0)
            source_type = finding.get("source_type") or "unknown"
        else:
            assessment = getattr(finding, "assessment", None)
            score = getattr(assessment, "score", 0) if assessment else getattr(finding, "score", 0)
            source_type = getattr(finding, "source_type", None) or "unknown"

        policy = self.get_policy(source_type)
        return int(score) >= policy.require_review_score

    def apply_redaction(
        self,
        finding_dict: dict[str, Any],
        analyst_tlp: TLPLevel = TLPLevel.AMBER,
    ) -> dict[str, Any]:
        """
        Redact sensitive raw text from a finding dict if TLP > analyst's clearance.

        Parameters
        ----------
        finding_dict : dict   Finding as returned by the API/DB layer
        analyst_tlp  : TLPLevel   The requesting analyst's maximum TLP clearance
        """
        finding_tlp_str = finding_dict.get("tlp", "TLP:AMBER")
        try:
            finding_tlp = TLPLevel(finding_tlp_str)
        except ValueError:
            finding_tlp = TLPLevel.AMBER

        if finding_tlp > analyst_tlp:
            redacted = dict(finding_dict)
            # Remove raw text fields — keep structured artifacts intact
            redacted.pop("raw_text", None)
            redacted.pop("deobfuscated_text", None)
            redacted.pop("normalized_text", None)
            redacted["_redacted"] = True
            redacted["_redaction_reason"] = (
                f"Finding TLP ({finding_tlp.value}) exceeds analyst clearance "
                f"({analyst_tlp.value})"
            )
            return redacted
        return finding_dict

    def check_retention(self, finding_age_days: int, source_type: str) -> bool:
        """
        Return True if the finding is within retention window (should be kept).
        Return False if it has exceeded retention and should be purged.
        A retention_days of 0 means keep forever.
        """
        policy = self.get_policy(source_type)
        if policy.retention_days == 0:
            return True
        return finding_age_days <= policy.retention_days

    def get_expired_finding_ids(
        self,
        findings: list[dict[str, Any]],
    ) -> list[int]:
        """
        Return a list of finding IDs that have exceeded their retention window.
        Expects each finding dict to have 'id', 'created_at', 'source_type' keys.
        """
        now = datetime.now(UTC)
        expired: list[int] = []
        for f in findings:
            created_at = f.get("created_at")
            if created_at is None:
                continue
            if isinstance(created_at, str):
                try:
                    created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                except ValueError:
                    continue
            age_days = (now - created_at).days
            stype = f.get("source_type") or "unknown"
            if not self.check_retention(age_days, stype):
                expired.append(f["id"])
        return expired

    def write_audit(
        self,
        event_type: str,
        payload: dict[str, Any],
        actor: str = "system",
    ) -> None:
        """
        Write an audit event to the audit_events table.
        Silently no-ops if store is not configured.
        """
        if not self.store:
            return
        try:
            self.store.write_audit_event({
                "event_type": event_type,
                "actor": actor,
                "payload": payload,
                "occurred_at": datetime.now(UTC).isoformat(),
            })
        except Exception as exc:
            logger.debug(f"[Governance] Audit write failed: {exc}")

    def list_policies(self) -> list[dict[str, Any]]:
        """Return all configured policies as a list of dicts."""
        return [p.to_dict() for p in self._policies.values()]
