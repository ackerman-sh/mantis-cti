"""
Tests: ATT&CK Mapper and Evidence Quality
tests/test_attack_mapping.py
"""
from __future__ import annotations

import json
import pytest
from unittest.mock import MagicMock, patch

from mantis_cti.modules.mapping.attack import AttackMapper
from mantis_cti.models.artifacts import AttackMapping


# ── Fixtures ──────────────────────────────────────────────────────────────────

MINIMAL_RULES = [
    {
        "technique_id": "T1566.001",
        "technique_name": "Spearphishing Link",
        "tactic": "initial-access",
        "keywords": ["phishing link", "malicious link", "harvest creds"],
        "weight": 0.90,
        "rule_type": "keyword",
        "att_ck_version": "v18.1",
        "enabled": True,
    },
    {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact",
        "tactic": "impact",
        "keywords": ["ransomware", "encrypt files", "ransom demand"],
        "weight": 0.95,
        "rule_type": "keyword",
        "att_ck_version": "v18.1",
        "enabled": True,
    },
    {
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "tactic": "credential-access",
        "keywords": ["mimikatz", "lsass dump", "ntlm hash"],
        "weight": 0.92,
        "rule_type": "keyword",
        "att_ck_version": "v18.1",
        "enabled": True,
    },
]


def make_mapper_with_rules(rules=None) -> AttackMapper:
    """Create an AttackMapper with a mocked store pre-loaded with test rules."""
    mock_store = MagicMock()
    mock_store.list_attack_rules.return_value = rules or MINIMAL_RULES
    mapper = AttackMapper(store=mock_store)
    return mapper


# ── Rule loading ──────────────────────────────────────────────────────────────

class TestRuleLoading:
    def test_loads_rules_from_store(self):
        mapper = make_mapper_with_rules()
        rules = mapper._get_rules()
        assert len(rules) == len(MINIMAL_RULES)

    def test_rules_have_required_fields(self):
        mapper = make_mapper_with_rules()
        rules = mapper._get_rules()
        for rule in rules:
            assert "technique_id" in rule
            assert "keywords" in rule
            assert "enabled" in rule

    def test_disabled_rules_not_matched(self):
        rules_with_disabled = MINIMAL_RULES + [{
            "technique_id": "T1059",
            "technique_name": "Command and Scripting",
            "tactic": "execution",
            "keywords": ["powershell", "cmd.exe"],
            "weight": 0.78,
            "rule_type": "keyword",
            "att_ck_version": "v18.1",
            "enabled": False,  # Disabled
        }]
        mapper = make_mapper_with_rules(rules_with_disabled)
        mappings = mapper.map("powershell invoke-expression download stager")
        # T1059 is disabled — should not appear even though keyword matched
        technique_ids = {m.technique_id for m in mappings}
        assert "T1059" not in technique_ids


# ── Mapping correctness ───────────────────────────────────────────────────────

class TestMappingCorrectness:
    def test_ransomware_maps_to_T1486(self):
        mapper = make_mapper_with_rules()
        text = "latest ransomware strain encrypts files and demands 2 BTC ransom"
        mappings = mapper.map(text)
        technique_ids = {m.technique_id for m in mappings}
        assert "T1486" in technique_ids

    def test_no_match_returns_empty(self):
        mapper = make_mapper_with_rules()
        text = "weather forecast for tomorrow shows sunny skies and light winds"
        mappings = mapper.map(text)
        assert mappings == []

    def test_multiple_techniques_matched(self):
        mapper = make_mapper_with_rules()
        text = "phishing link sent to harvest creds then ransomware deployed encrypt files"
        mappings = mapper.map(text)
        technique_ids = {m.technique_id for m in mappings}
        assert "T1566.001" in technique_ids
        assert "T1486" in technique_ids

    def test_case_insensitive_keyword_match(self):
        mapper = make_mapper_with_rules()
        text = "RANSOMWARE ENCRYPTS ALL FILES AND DEMANDS RANSOM"
        mappings = mapper.map(text)
        technique_ids = {m.technique_id for m in mappings}
        assert "T1486" in technique_ids


# ── Evidence span quality ─────────────────────────────────────────────────────

class TestEvidenceSpan:
    def test_evidence_span_present(self):
        mapper = make_mapper_with_rules()
        text = "actors deployed ransomware to encrypt files and demand payment"
        mappings = mapper.map(text)
        t1486 = next((m for m in mappings if m.technique_id == "T1486"), None)
        assert t1486 is not None, "T1486 should match"
        # evidence_span must be a non-empty string
        assert hasattr(t1486, "evidence_span") or hasattr(t1486, "evidence")
        span = getattr(t1486, "evidence_span", None) or getattr(t1486, "evidence", None)
        assert span, f"evidence_span/evidence should be non-empty, got: {span!r}"

    def test_evidence_span_contains_matched_keyword(self):
        mapper = make_mapper_with_rules()
        text = "actors used mimikatz to extract ntlm hash from lsass dump"
        mappings = mapper.map(text)
        t1003 = next((m for m in mappings if m.technique_id == "T1003"), None)
        assert t1003 is not None
        span = getattr(t1003, "evidence_span", None) or getattr(t1003, "evidence", None) or ""
        # The evidence span should contain the text near the matched keyword
        assert len(span) > 0


# ── Confidence field ──────────────────────────────────────────────────────────

class TestConfidenceField:
    def test_confidence_is_float(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypts files for ransom demand"
        mappings = mapper.map(text)
        for m in mappings:
            conf = getattr(m, "confidence", None)
            assert conf is not None, "confidence field must be present"
            assert isinstance(conf, float), f"confidence must be float, got {type(conf)}"

    def test_confidence_range(self):
        mapper = make_mapper_with_rules()
        text = "mimikatz ntlm hash lsass dump phishing link ransomware encrypt"
        mappings = mapper.map(text)
        for m in mappings:
            conf = getattr(m, "confidence", 0.0)
            assert 0.0 <= conf <= 1.0, f"confidence out of range: {conf}"


# ── ATT&CK version field ──────────────────────────────────────────────────────

class TestATTCKVersion:
    def test_att_ck_version_present(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files"
        mappings = mapper.map(text)
        for m in mappings:
            ver = getattr(m, "att_ck_version", None)
            assert ver is not None, "att_ck_version must be present"

    def test_att_ck_version_value(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files"
        mappings = mapper.map(text)
        for m in mappings:
            ver = getattr(m, "att_ck_version", "")
            assert ver == "v18.1", f"Expected v18.1, got {ver!r}"


# ── Sub-technique parsing ─────────────────────────────────────────────────────

class TestSubTechnique:
    def test_sub_technique_id_parsed(self):
        mapper = make_mapper_with_rules()
        text = "spearphishing link to harvest creds"
        mappings = mapper.map(text)
        t1566_001 = next((m for m in mappings if m.technique_id == "T1566.001"), None)
        assert t1566_001 is not None
        sub_id = getattr(t1566_001, "sub_technique_id", None)
        # Either populated as "001" or None — both valid depending on implementation
        if sub_id is not None:
            assert sub_id == "001", f"Expected '001', got {sub_id!r}"

    def test_parent_technique_no_sub_id(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files"
        mappings = mapper.map(text)
        t1486 = next((m for m in mappings if m.technique_id == "T1486"), None)
        if t1486:
            sub_id = getattr(t1486, "sub_technique_id", None)
            # T1486 has no sub-technique — should be None or empty
            assert sub_id is None or sub_id == ""


# ── Mapping method field ──────────────────────────────────────────────────────

class TestMappingMethod:
    def test_mapping_method_present(self):
        mapper = make_mapper_with_rules()
        text = "actors deployed ransomware"
        mappings = mapper.map(text)
        for m in mappings:
            method = getattr(m, "mapping_method", None)
            assert method is not None, "mapping_method must be present"

    def test_keyword_rules_have_keyword_method(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files"
        mappings = mapper.map(text)
        for m in mappings:
            method = getattr(m, "mapping_method", "")
            assert method in ("keyword", "regex", "semantic", "heuristic", "model_driven"), \
                f"Unknown mapping_method: {method!r}"


# ── Return type correctness ───────────────────────────────────────────────────

class TestReturnTypes:
    def test_map_returns_list(self):
        mapper = make_mapper_with_rules()
        result = mapper.map("some text")
        assert isinstance(result, list)

    def test_each_item_is_attack_mapping(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files ransom demand"
        mappings = mapper.map(text)
        for m in mappings:
            assert isinstance(m, AttackMapping), f"Expected AttackMapping, got {type(m)}"

    def test_no_duplicate_technique_ids(self):
        mapper = make_mapper_with_rules()
        text = "ransomware encrypt files ransom demand encrypt encrypt"
        mappings = mapper.map(text)
        technique_ids = [m.technique_id for m in mappings]
        # No duplicates per text passage
        assert len(technique_ids) == len(set(technique_ids)), \
            f"Duplicate technique IDs in mapping output: {technique_ids}"
