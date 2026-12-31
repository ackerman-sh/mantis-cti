"""
Tests: Governance Engine
tests/test_governance.py
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest

from mantis_cti.modules.policy.governance import (
    TLPLevel,
    GovernancePolicy,
    GovernanceEngine,
    DEFAULT_POLICIES,
)


# ── TLPLevel ──────────────────────────────────────────────────────────────────

class TestTLPLevel:
    def test_enum_values(self):
        assert TLPLevel.CLEAR.value == "TLP:CLEAR"
        assert TLPLevel.GREEN.value == "TLP:GREEN"
        assert TLPLevel.AMBER.value == "TLP:AMBER"
        assert TLPLevel.RED.value   == "TLP:RED"

    def test_rank_ordering(self):
        assert TLPLevel.CLEAR < TLPLevel.GREEN
        assert TLPLevel.GREEN < TLPLevel.AMBER
        assert TLPLevel.AMBER < TLPLevel.RED

    def test_equality(self):
        assert TLPLevel.AMBER == TLPLevel.AMBER
        assert TLPLevel.RED != TLPLevel.GREEN

    def test_ge_le(self):
        assert TLPLevel.RED >= TLPLevel.AMBER
        assert TLPLevel.GREEN <= TLPLevel.AMBER


# ── Default Policies ──────────────────────────────────────────────────────────

class TestDefaultPolicies:
    def test_dark_web_amber(self):
        assert DEFAULT_POLICIES["dark_web"].tlp_level == TLPLevel.AMBER

    def test_surface_web_green(self):
        assert DEFAULT_POLICIES["surface_web"].tlp_level == TLPLevel.GREEN

    def test_all_source_types_present(self):
        for stype in ("dark_web", "surface_web", "paste_site", "feed", "unknown"):
            assert stype in DEFAULT_POLICIES

    def test_policy_to_dict(self):
        policy = DEFAULT_POLICIES["dark_web"]
        d = policy.to_dict()
        assert "tlp_level" in d
        assert "retention_days" in d
        assert "require_review_score" in d


# ── GovernanceEngine.assign_tlp ───────────────────────────────────────────────

class TestAssignTLP:
    engine = GovernanceEngine()

    def test_dark_web_source_amber(self):
        source = MagicMock()
        source.platform_type = "dark_web"
        assert self.engine.assign_tlp(source) == TLPLevel.AMBER

    def test_surface_web_source_green(self):
        source = {"platform_type": "surface_web"}
        assert self.engine.assign_tlp(source) == TLPLevel.GREEN

    def test_dict_source_type(self):
        assert self.engine.assign_tlp({"source_type": "paste_site"}) == TLPLevel.AMBER

    def test_unknown_type_defaults_to_amber(self):
        assert self.engine.assign_tlp({"platform_type": "mystery_type"}) == TLPLevel.AMBER

    def test_none_platform_type_defaults(self):
        assert self.engine.assign_tlp({}) == TLPLevel.AMBER


# ── GovernanceEngine.check_review_gate ───────────────────────────────────────

class TestReviewGate:
    engine = GovernanceEngine()

    def test_high_score_dark_web_needs_review(self):
        finding = {"score": 8, "source_type": "dark_web"}
        # Dark web threshold is 6
        assert self.engine.check_review_gate(finding) is True

    def test_low_score_no_review(self):
        finding = {"score": 3, "source_type": "dark_web"}
        assert self.engine.check_review_gate(finding) is False

    def test_exact_threshold_triggers_review(self):
        finding = {"score": 6, "source_type": "dark_web"}
        assert self.engine.check_review_gate(finding) is True

    def test_surface_web_higher_threshold(self):
        # Surface web threshold is 8 — score 7 should NOT trigger
        finding = {"score": 7, "source_type": "surface_web"}
        assert self.engine.check_review_gate(finding) is False

    def test_score_9_surface_web_triggers(self):
        finding = {"score": 9, "source_type": "surface_web"}
        assert self.engine.check_review_gate(finding) is True


# ── GovernanceEngine.apply_redaction ─────────────────────────────────────────

class TestRedaction:
    engine = GovernanceEngine()

    def test_higher_tlp_redacted(self):
        finding = {
            "tlp": "TLP:RED",
            "summary": "High severity finding",
            "raw_text": "SENSITIVE RAW CONTENT",
            "score": 9,
        }
        result = self.engine.apply_redaction(finding, analyst_tlp=TLPLevel.AMBER)
        assert "raw_text" not in result
        assert result.get("_redacted") is True

    def test_equal_tlp_not_redacted(self):
        finding = {
            "tlp": "TLP:AMBER",
            "summary": "Finding",
            "raw_text": "raw content",
            "score": 7,
        }
        result = self.engine.apply_redaction(finding, analyst_tlp=TLPLevel.AMBER)
        assert result.get("_redacted") is not True
        assert "raw_text" in result

    def test_lower_tlp_not_redacted(self):
        finding = {
            "tlp": "TLP:GREEN",
            "summary": "Low finding",
            "raw_text": "content",
            "score": 3,
        }
        result = self.engine.apply_redaction(finding, analyst_tlp=TLPLevel.AMBER)
        assert "raw_text" in result

    def test_redaction_preserves_structured_fields(self):
        finding = {
            "tlp": "TLP:RED",
            "summary": "Important finding",
            "raw_text": "RAW",
            "score": 9,
            "artifacts": {"domains": ["evil.com"]},
        }
        result = self.engine.apply_redaction(finding, analyst_tlp=TLPLevel.AMBER)
        assert "summary" in result
        assert "artifacts" in result
        assert "raw_text" not in result

    def test_unknown_tlp_defaults_to_amber(self):
        finding = {"tlp": "TLP:UNKNOWN", "raw_text": "content", "score": 5}
        result = self.engine.apply_redaction(finding, analyst_tlp=TLPLevel.GREEN)
        # UNKNOWN defaults to AMBER which is > GREEN — should redact
        assert "raw_text" not in result


# ── GovernanceEngine.check_retention ─────────────────────────────────────────

class TestRetention:
    engine = GovernanceEngine()

    def test_within_retention_window(self):
        assert self.engine.check_retention(30, "dark_web") is True  # 180 day limit

    def test_exceeded_retention_window(self):
        assert self.engine.check_retention(200, "dark_web") is False  # > 180 days

    def test_zero_retention_keeps_forever(self):
        policy = GovernancePolicy(source_type="custom", retention_days=0)
        engine = GovernanceEngine(custom_policies={"custom": policy})
        assert engine.check_retention(9999, "custom") is True

    def test_get_expired_finding_ids(self):
        now = datetime.now(UTC)
        findings = [
            {"id": 1, "created_at": (now - timedelta(days=200)).isoformat(), "source_type": "dark_web"},  # expired (>180)
            {"id": 2, "created_at": (now - timedelta(days=30)).isoformat(),  "source_type": "dark_web"},  # fresh
            {"id": 3, "created_at": (now - timedelta(days=100)).isoformat(), "source_type": "paste_site"}, # expired paste (>60)
        ]
        expired = self.engine.get_expired_finding_ids(findings)
        assert 1 in expired   # dark_web > 180 days
        assert 2 not in expired
        assert 3 in expired   # paste_site > 60 days

    def test_missing_created_at_skipped(self):
        findings = [{"id": 1, "source_type": "dark_web"}]  # no created_at
        expired = self.engine.get_expired_finding_ids(findings)
        assert 1 not in expired


# ── GovernanceEngine.write_audit ─────────────────────────────────────────────

class TestAuditWrite:
    def test_audit_write_calls_store(self):
        mock_store = MagicMock()
        engine = GovernanceEngine(store=mock_store)
        engine.write_audit("finding_created", {"finding_id": 42, "score": 8})
        mock_store.write_audit_event.assert_called_once()
        call_args = mock_store.write_audit_event.call_args[0][0]
        assert call_args["event_type"] == "finding_created"
        assert call_args["payload"]["finding_id"] == 42

    def test_audit_noop_without_store(self):
        engine = GovernanceEngine(store=None)
        # Should not raise
        engine.write_audit("test_event", {"key": "value"})

    def test_audit_write_with_actor(self):
        mock_store = MagicMock()
        engine = GovernanceEngine(store=mock_store)
        engine.write_audit("rule_modified", {"rule_id": 5}, actor="analyst-1")
        call_args = mock_store.write_audit_event.call_args[0][0]
        assert call_args["actor"] == "analyst-1"


# ── list_policies ─────────────────────────────────────────────────────────────

class TestListPolicies:
    def test_returns_list(self):
        engine = GovernanceEngine()
        policies = engine.list_policies()
        assert isinstance(policies, list)
        assert len(policies) >= 5  # At least 5 default source types

    def test_custom_policy_included(self):
        custom = GovernancePolicy(source_type="custom_feed", tlp_level=TLPLevel.RED)
        engine = GovernanceEngine(custom_policies={"custom_feed": custom})
        policies = engine.list_policies()
        names = [p["source_type"] for p in policies]
        assert "custom_feed" in names
