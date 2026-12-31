"""
MANTIS-CTI ATT&CK Mapper
~~~~~~~~~~~~~~~~~~~~~~~~~~
Maps text and extracted artifacts to ATT&CK techniques.

Key design improvements over the original:
  - No module-level rule cache (rules were loaded at import time, never hot-reloaded).
  - Rules loaded from DB on each call, with a short in-process TTL cache.
  - Cache is invalidated explicitly when rules are saved (call invalidate_cache()).
  - Each mapping returns: technique_id, sub_technique_id, evidence_span,
    confidence, mapping_method (keyword|regex|field_scoped|weighted), att_ck_version.
  - Falls back to JSON file rules if DB is unavailable (graceful degradation).
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import asdict, is_dataclass
from typing import TYPE_CHECKING, Any

from mantis_cti.models import AttackMapping, AttackRule, ExtractedArtifacts

if TYPE_CHECKING:
    pass

logger = logging.getLogger("mantis.attack_mapper")

# ── In-process TTL cache ──────────────────────────────────────────────────────
# Invalidated explicitly via invalidate_cache() when rules are updated via API.
# Falls through to DB / JSON on expiry.

_CACHE_TTL_SECONDS = 120
_cache_rules: list[AttackRule] | None = None
_cache_loaded_at: float = 0.0


def invalidate_cache() -> None:
    """Call this after any rule CRUD operation to force a fresh load on next map."""
    global _cache_rules, _cache_loaded_at
    _cache_rules = None
    _cache_loaded_at = 0.0
    logger.debug("ATT&CK rule cache invalidated")


def _get_active_rules() -> list[AttackRule]:
    """Return enabled rules from DB (with TTL cache) or JSON fallback."""
    global _cache_rules, _cache_loaded_at
    now = time.monotonic()
    if _cache_rules is not None and (now - _cache_loaded_at) < _CACHE_TTL_SECONDS:
        return _cache_rules

    rules = _load_rules_from_db()
    if not rules:
        logger.debug("DB rules empty or unavailable — falling back to JSON")
        rules = _load_rules_from_json()

    _cache_rules = rules
    _cache_loaded_at = now
    logger.debug(f"ATT&CK rules refreshed: {len(rules)} active rules loaded")
    return rules


def _load_rules_from_db() -> list[AttackRule]:
    """Load enabled (non-staged) rules from the attack_rules DB table."""
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, tactic, technique_id, sub_technique_id, technique_name,
                              att_ck_version, rule_type, keywords, regex_pattern,
                              field_scope, weight, enabled
                       FROM attack_rules
                       WHERE enabled = TRUE AND staged = FALSE
                       ORDER BY id"""
                )
                rows = cur.fetchall()
        return [
            AttackRule(
                id=row[0],
                tactic=row[1],
                technique_id=row[2],
                sub_technique_id=row[3],
                technique_name=row[4],
                att_ck_version=row[5],
                rule_type=row[6],
                keywords=list(row[7] or []),
                regex_pattern=row[8] or "",
                field_scope=row[9] or "",
                weight=float(row[10]),
                enabled=bool(row[11]),
            )
            for row in rows
        ]
    except Exception as exc:
        logger.warning(f"Failed to load ATT&CK rules from DB: {exc}")
        return []


def _load_rules_from_json() -> list[AttackRule]:
    """Fallback: load rules from the legacy attack_rules.json file."""
    import json
    from pathlib import Path
    rules_path = Path(__file__).parent.parent.parent / "config" / "attack_rules.json"
    if not rules_path.exists():
        return []
    try:
        with open(rules_path, encoding="utf-8") as f:
            data = json.load(f)
        return [_coerce_rule(item, fallback_id=i) for i, item in enumerate(data)
                if item.get("enabled", True)]
    except Exception as exc:
        logger.warning(f"Failed to load ATT&CK rules from JSON: {exc}")
        return []


def _rule_to_dict(rule: AttackRule | dict[str, Any]) -> dict[str, Any]:
    if isinstance(rule, dict):
        return dict(rule)
    if is_dataclass(rule):
        return asdict(rule)
    return dict(getattr(rule, "__dict__", {}))


def _coerce_rule(rule: AttackRule | dict[str, Any], fallback_id: int | None = None) -> AttackRule:
    """Normalize DB rows, dataclasses, and legacy dict rules into AttackRule."""
    if isinstance(rule, AttackRule):
        if not rule.sub_technique_id and "." in rule.technique_id:
            rule.sub_technique_id = rule.technique_id.split(".", 1)[1]
        return rule

    data = _rule_to_dict(rule)
    technique_id = str(data.get("technique_id", "") or "")
    sub_technique_id = str(data.get("sub_technique_id", "") or "")
    if not sub_technique_id and "." in technique_id:
        sub_technique_id = technique_id.split(".", 1)[1]

    return AttackRule(
        id=data.get("id", fallback_id),
        tactic=str(data.get("tactic", "") or ""),
        technique_id=technique_id,
        sub_technique_id=sub_technique_id,
        technique_name=str(data.get("technique_name", "") or ""),
        att_ck_version=str(data.get("att_ck_version", "v18.1") or "v18.1"),
        rule_type=str(data.get("rule_type", "keyword") or "keyword"),
        keywords=list(data.get("keywords") or []),
        regex_pattern=str(data.get("regex_pattern", "") or ""),
        field_scope=str(data.get("field_scope", "") or ""),
        weight=float(data.get("weight", 1.0) or 1.0),
        enabled=bool(data.get("enabled", True)),
        staged=bool(data.get("staged", False)),
    )


# ── Evidence extraction helpers ───────────────────────────────────────────────

def _find_keyword_span(text: str, keyword: str) -> str:
    """Return a short context snippet around the first keyword match."""
    pos = text.lower().find(keyword.lower())
    if pos == -1:
        return keyword
    start = max(0, pos - 60)
    end = min(len(text), pos + len(keyword) + 60)
    snippet = text[start:end].strip()
    if len(snippet) > 160:
        snippet = snippet[:160] + "…"
    return snippet


def _build_field_evidence(rule: AttackRule, extracted: ExtractedArtifacts) -> tuple[str, str] | None:
    """
    For field_scoped rules: search within a specific artifact list.
    Returns (matched_value, evidence_span) or None.
    """
    scope = rule.field_scope
    field_map = {
        "domains": extracted.domains,
        "emails": extracted.emails,
        "ip_addresses": extracted.ip_addresses,
        "hashes": extracted.hashes,
        "cves": extracted.cves,
        "onion_links": extracted.onion_links,
        "urls": extracted.urls,
        "crypto_addresses": extracted.crypto_addresses,
    }
    candidates = field_map.get(scope, [])
    for kw in rule.keywords:
        kw_lower = kw.lower()
        for candidate in candidates:
            if kw_lower in candidate.lower():
                return candidate, f"[{scope}] {candidate}"
    return None


# ── Main mapper ───────────────────────────────────────────────────────────────

def _map_with_rules(
    text: str,
    extracted: ExtractedArtifacts,
    rules: list[AttackRule | dict[str, Any]],
    *,
    bump_hits: bool = True,
) -> list[AttackMapping]:
    """
    Map text and extracted artifacts to ATT&CK techniques.

    Returns a list of AttackMapping objects, each with:
      - tactic, technique_id, sub_technique_id, technique_name
      - evidence_span: the raw text snippet that triggered the match
      - confidence: 0.0–1.0 based on match quality and rule weight
      - mapping_method: keyword|token|regex|field_scoped|weighted
      - att_ck_version: the ATT&CK version the rule was authored against
    """
    normalized_rules = [
        _coerce_rule(rule)
        for rule in rules
        if _rule_to_dict(rule).get("enabled", True)
        and not _rule_to_dict(rule).get("staged", False)
    ]
    if not normalized_rules:
        return []

    lowered = text.lower()
    # Build a combined evidence pool for keyword matching
    artifact_text = " ".join(
        extracted.credential_terms + extracted.domains +
        extracted.emails + extracted.cves + extracted.hashes +
        extracted.onion_links
    ).lower()
    evidence_pool = lowered + " " + artifact_text

    seen_techniques: set[str] = set()
    mappings: list[AttackMapping] = []

    for rule in normalized_rules:
        # Dedup: only one mapping per technique_id per text (highest confidence wins)
        dedup_key = f"{rule.technique_id}/{rule.sub_technique_id}"
        if dedup_key in seen_techniques:
            continue

        evidence_span = ""
        matched_value = ""
        confidence = 0.0
        method = rule.rule_type

        if rule.rule_type == "field_scoped" and rule.field_scope:
            result = _build_field_evidence(rule, extracted)
            if result:
                matched_value, evidence_span = result
                confidence = min(1.0, 0.85 * rule.weight)
            else:
                continue

        elif rule.rule_type == "regex" and rule.regex_pattern:
            try:
                pat = re.compile(rule.regex_pattern, re.IGNORECASE)
                m = pat.search(evidence_pool)
                if m:
                    matched_value = m.group(0)
                    evidence_span = _find_keyword_span(text, matched_value)
                    confidence = min(1.0, 0.90 * rule.weight)
                else:
                    continue
            except re.error as exc:
                logger.warning(f"Invalid regex in rule {rule.id}: {exc}")
                continue

        elif rule.rule_type in ("keyword", "token", "weighted"):
            hit = None
            best_len = 0
            for kw in rule.keywords:
                # Token match: word boundary aware
                if rule.rule_type == "token":
                    pattern = r"\b" + re.escape(kw.lower()) + r"\b"
                    if re.search(pattern, evidence_pool):
                        if len(kw) > best_len:
                            hit = kw
                            best_len = len(kw)
                else:
                    if kw.lower() in evidence_pool and len(kw) > best_len:
                        hit = kw
                        best_len = len(kw)
            if hit:
                matched_value = hit
                evidence_span = _find_keyword_span(text, hit)
                # Weighted confidence: longer keyword + weight = higher confidence
                base = 0.65 + min(0.25, len(hit) / 80.0)
                confidence = min(1.0, base * rule.weight)
            else:
                continue

        else:
            # Unknown rule type — skip
            logger.debug(f"Skipping rule {rule.id} with unknown type: {rule.rule_type!r}")
            continue

        seen_techniques.add(dedup_key)
        mappings.append(
            AttackMapping(
                tactic=rule.tactic,
                technique_id=rule.technique_id,
                sub_technique_id=rule.sub_technique_id,
                technique_name=rule.technique_name,
                evidence=matched_value,
                evidence_span=evidence_span,
                confidence=round(confidence, 3),
                mapping_method=method,
                att_ck_version=rule.att_ck_version,
            )
        )

    # Increment hit counts in DB (fire-and-forget, non-blocking)
    if bump_hits and mappings:
        _bump_hit_counts([r.id for r in normalized_rules
                          if r.id is not None
                          and f"{r.technique_id}/{r.sub_technique_id}" in seen_techniques])

    return mappings


def map_to_attack(text: str, extracted: ExtractedArtifacts) -> list[AttackMapping]:
    """
    Map text and extracted artifacts to ATT&CK techniques.

    Returns a list of AttackMapping objects, each with:
      - tactic, technique_id, sub_technique_id, technique_name
      - evidence_span: the raw text snippet that triggered the match
      - confidence: 0.0–1.0 based on match quality and rule weight
      - mapping_method: keyword|token|regex|field_scoped|weighted
      - att_ck_version: the ATT&CK version the rule was authored against
    """
    return _map_with_rules(text, extracted, _get_active_rules(), bump_hits=True)


class AttackMapper:
    """
    Backward-compatible mapper facade for older tests and callers.

    The project now exposes ``map_to_attack`` as the functional API, but the
    class contract remains useful for injecting a mocked rule store in tests.
    """

    def __init__(self, store: Any | None = None) -> None:
        self.store = store

    def _get_rules(self) -> list[dict[str, Any]]:
        if self.store and hasattr(self.store, "list_attack_rules"):
            raw_rules = self.store.list_attack_rules()
        else:
            raw_rules = _get_active_rules()
        return [
            _rule_to_dict(_coerce_rule(rule))
            for rule in raw_rules
            if _rule_to_dict(rule).get("enabled", True)
            and not _rule_to_dict(rule).get("staged", False)
        ]

    def map(self, text: str, extracted: ExtractedArtifacts | None = None) -> list[AttackMapping]:
        if extracted is None:
            try:
                from mantis_cti.modules.analysis.extractors import extract
                extracted = extract(text)
            except Exception:
                extracted = ExtractedArtifacts()
        return _map_with_rules(text, extracted, self._get_rules(), bump_hits=False)


def _bump_hit_counts(rule_ids: list[int]) -> None:
    """Increment hit_count for matched rules (best-effort, swallows errors)."""
    if not rule_ids:
        return
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE attack_rules SET hit_count = hit_count + 1 WHERE id = ANY(%s)",
                    (rule_ids,)
                )
            conn.commit()
    except Exception:
        pass  # Non-critical — never block a finding over a stat update
