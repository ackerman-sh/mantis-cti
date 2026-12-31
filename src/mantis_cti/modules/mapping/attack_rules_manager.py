"""
MANTIS-CTI ATT&CK Rules Manager
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
DB-backed rule CRUD — replaces the positional-ID flat JSON file.

On startup:
  - migrate_json_to_db() is called if the attack_rules table is empty.
  - Existing attack_rules.json entries are imported with stable DB IDs.
  - The JSON file is kept as a read-only fallback archive.

After any write operation:
  - The mapper's in-process cache is explicitly invalidated (hot-reload).
  - attack_coverage table is kept in sync.

Supported rule types:
  keyword       - any keyword in the keyword list matches in the full text
  token         - word-boundary aware keyword match (avoids substring false positives)
  regex         - single compiled regex pattern match in full text
  field_scoped  - keyword match within a specific artifact field (domains, emails, etc.)
  weighted      - keyword match with configurable weighting factor
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from mantis_cti.models import AttackRule

logger = logging.getLogger("mantis.rules_manager")

RULES_JSON_PATH = Path(__file__).resolve().parents[2] / "config" / "attack_rules.json"

VALID_RULE_TYPES = {"keyword", "token", "regex", "field_scoped", "weighted"}
VALID_FIELD_SCOPES = {
    "domains", "emails", "ip_addresses", "hashes", "cves",
    "onion_links", "urls", "crypto_addresses",
}


# ── JSON Migration ────────────────────────────────────────────────────────────

def migrate_json_to_db() -> int:
    """
    On first run: import existing attack_rules.json into the DB.
    Returns the number of rules imported. Safe to call multiple times —
    only runs if the attack_rules table is empty.
    """
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM attack_rules")
                count = int(cur.fetchone()[0])
        if count > 0:
            return 0  # Already seeded — skip
    except Exception as exc:
        logger.warning(f"Cannot check attack_rules table: {exc}")
        return 0

    if not RULES_JSON_PATH.exists():
        logger.info("No attack_rules.json found — skipping JSON migration")
        return 0

    try:
        with open(RULES_JSON_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        logger.error(f"Failed to read attack_rules.json: {exc}")
        return 0

    imported = 0
    for item in data:
        try:
            rule = AttackRule(
                tactic=item.get("tactic", ""),
                technique_id=item.get("technique_id", ""),
                technique_name=item.get("technique_name", ""),
                keywords=item.get("keywords", []),
                enabled=item.get("enabled", True),
            )
            add_rule(rule)
            imported += 1
        except Exception as exc:
            logger.warning(f"Skipping malformed rule during migration: {exc}")

    logger.info(f"Migrated {imported} rules from attack_rules.json to DB")
    return imported


# ── CRUD ──────────────────────────────────────────────────────────────────────

def list_rules(enabled_only: bool = False) -> list[AttackRule]:
    """Return all rules from DB (optionally filtered to enabled only)."""
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                where = "WHERE enabled = TRUE AND staged = FALSE" if enabled_only else ""
                cur.execute(
                    f"""SELECT id, tactic, technique_id, sub_technique_id, technique_name,
                               att_ck_version, rule_type, keywords, regex_pattern,
                               field_scope, weight, test_inputs, enabled, staged,
                               hit_count, owner, review_status, version
                        FROM attack_rules {where} ORDER BY id"""
                )
                rows = cur.fetchall()
        return [
            AttackRule(
                id=row[0],
                tactic=row[1],
                technique_id=row[2],
                sub_technique_id=row[3] or "",
                technique_name=row[4],
                att_ck_version=row[5],
                rule_type=row[6],
                keywords=list(row[7] or []),
                regex_pattern=row[8] or "",
                field_scope=row[9] or "",
                weight=float(row[10]),
                test_inputs=list(row[11] or []),
                enabled=bool(row[12]),
                staged=bool(row[13]),
                hit_count=int(row[14]),
                owner=row[15] or "",
                review_status=row[16] or "pending",
                version=int(row[17]),
            )
            for row in rows
        ]
    except Exception as exc:
        logger.error(f"Failed to list rules from DB: {exc}")
        return []


def list_enabled_rules() -> list[AttackRule]:
    return list_rules(enabled_only=True)


def get_rule(rule_id: int) -> AttackRule | None:
    """Fetch a single rule by stable DB id."""
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, tactic, technique_id, sub_technique_id, technique_name,
                              att_ck_version, rule_type, keywords, regex_pattern,
                              field_scope, weight, test_inputs, enabled, staged,
                              hit_count, owner, review_status, version
                       FROM attack_rules WHERE id = %s""",
                    (rule_id,)
                )
                row = cur.fetchone()
        if not row:
            return None
        return AttackRule(
            id=row[0], tactic=row[1], technique_id=row[2], sub_technique_id=row[3] or "",
            technique_name=row[4], att_ck_version=row[5], rule_type=row[6],
            keywords=list(row[7] or []), regex_pattern=row[8] or "",
            field_scope=row[9] or "", weight=float(row[10]),
            test_inputs=list(row[11] or []), enabled=bool(row[12]),
            staged=bool(row[13]), hit_count=int(row[14]), owner=row[15] or "",
            review_status=row[16] or "pending", version=int(row[17]),
        )
    except Exception as exc:
        logger.error(f"Failed to get rule {rule_id}: {exc}")
        return None


def add_rule(rule: AttackRule) -> AttackRule:
    """Insert a new rule, return it with its stable DB id."""
    _validate_rule(rule)
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO attack_rules (
                           tactic, technique_id, sub_technique_id, technique_name,
                           att_ck_version, rule_type, keywords, regex_pattern,
                           field_scope, weight, test_inputs, enabled, staged, owner
                       )
                       VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s::jsonb, %s, %s, %s)
                       RETURNING id""",
                    (
                        rule.tactic, rule.technique_id, rule.sub_technique_id,
                        rule.technique_name, rule.att_ck_version, rule.rule_type,
                        json.dumps(rule.keywords), rule.regex_pattern,
                        rule.field_scope, rule.weight, json.dumps(rule.test_inputs),
                        rule.enabled, rule.staged, rule.owner,
                    )
                )
                rule.id = int(cur.fetchone()[0])
            conn.commit()
        logger.info(f"Rule added: id={rule.id} {rule.technique_id} ({rule.technique_name})")
        _sync_coverage(rule)
        _invalidate_mapper_cache()
        return rule
    except Exception as exc:
        logger.error(f"Failed to add rule: {exc}")
        raise


def update_rule(rule_id: int, updates: dict[str, Any]) -> AttackRule | None:
    """
    Update fields of a rule by stable DB id — never shifts other IDs.
    Automatically increments version.
    """
    allowed = {
        "tactic", "technique_id", "sub_technique_id", "technique_name",
        "att_ck_version", "rule_type", "keywords", "regex_pattern",
        "field_scope", "weight", "test_inputs", "enabled", "staged",
        "owner", "review_status",
    }
    safe = {k: v for k, v in updates.items() if k in allowed}
    if not safe:
        return get_rule(rule_id)

    # Serialize list fields to JSON strings for psycopg
    pg_safe: dict[str, Any] = {}
    for k, v in safe.items():
        if k in ("keywords", "test_inputs"):
            pg_safe[k] = json.dumps(v if isinstance(v, list) else [])
        else:
            pg_safe[k] = v

    set_clause = ", ".join(
        f"{k} = %s::jsonb" if k in ("keywords", "test_inputs") else f"{k} = %s"
        for k in pg_safe
    )
    set_clause += ", version = version + 1, updated_at = NOW()"

    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE attack_rules SET {set_clause} WHERE id = %s RETURNING id",
                    list(pg_safe.values()) + [rule_id]
                )
                updated = cur.fetchone()
            conn.commit()
        if not updated:
            return None
        logger.info(f"Rule {rule_id} updated: {list(safe.keys())}")
        _invalidate_mapper_cache()
        updated_rule = get_rule(rule_id)
        if updated_rule:
            _sync_coverage(updated_rule)
        return updated_rule
    except Exception as exc:
        logger.error(f"Failed to update rule {rule_id}: {exc}")
        raise


def delete_rule(rule_id: int) -> bool:
    """
    Delete a rule by stable DB id.
    IDs of other rules are NOT affected (unlike the old JSON positional approach).
    """
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        with store.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM attack_rules WHERE id = %s RETURNING technique_id", (rule_id,))
                row = cur.fetchone()
            conn.commit()
        if not row:
            return False
        logger.info(f"Rule {rule_id} deleted (technique: {row[0]})")
        _invalidate_mapper_cache()
        return True
    except Exception as exc:
        logger.error(f"Failed to delete rule {rule_id}: {exc}")
        return False


def toggle_rule(rule_id: int, enabled: bool) -> AttackRule | None:
    """Enable or disable a rule without deleting it."""
    return update_rule(rule_id, {"enabled": enabled})


def publish_staged_rule(rule_id: int) -> AttackRule | None:
    """Move a staged rule into the live pipeline."""
    return update_rule(rule_id, {"staged": False, "enabled": True})


# ── Rule validation ───────────────────────────────────────────────────────────

def _validate_rule(rule: AttackRule) -> None:
    if not rule.tactic:
        raise ValueError("Rule must have a tactic")
    if not rule.technique_id:
        raise ValueError("Rule must have a technique_id")
    if rule.rule_type not in VALID_RULE_TYPES:
        raise ValueError(f"Invalid rule_type: {rule.rule_type!r}. Must be one of {VALID_RULE_TYPES}")
    if rule.rule_type in ("keyword", "token", "weighted") and not rule.keywords:
        raise ValueError(f"Rule type {rule.rule_type!r} requires at least one keyword")
    if rule.rule_type == "regex" and not rule.regex_pattern:
        raise ValueError("Rule type 'regex' requires a regex_pattern")
    if rule.rule_type == "field_scoped":
        if not rule.field_scope:
            raise ValueError("Rule type 'field_scoped' requires a field_scope")
        if rule.field_scope not in VALID_FIELD_SCOPES:
            raise ValueError(f"Invalid field_scope: {rule.field_scope!r}")
        if not rule.keywords:
            raise ValueError("Rule type 'field_scoped' requires at least one keyword")


# ── Preview / Testing ─────────────────────────────────────────────────────────

def preview_rule_hits(rule: AttackRule, sample_texts: list[str]) -> list[dict[str, Any]]:
    """
    Test a rule against sample texts without saving it.
    Returns a list of hit results for the rule builder UI preview.
    """
    from mantis_cti.modules.mapping.attack import map_to_attack
    from mantis_cti.models import ExtractedArtifacts
    results = []
    for text in sample_texts:
        mappings = map_to_attack.__wrapped__(text, ExtractedArtifacts(), [rule]) \
            if hasattr(map_to_attack, "__wrapped__") else []
        results.append({
            "text_preview": text[:120],
            "hit": bool(mappings),
            "evidence_span": mappings[0].evidence_span if mappings else "",
            "confidence": mappings[0].confidence if mappings else 0.0,
        })
    return results


# ── Coverage sync ─────────────────────────────────────────────────────────────

def _sync_coverage(rule: AttackRule) -> None:
    """Keep attack_coverage table in sync when a rule is added/updated."""
    try:
        from mantis_cti.storage.postgres import PostgresStore
        store = PostgresStore()
        store.upsert_attack_coverage(
            rule_id=rule.id,
            technique_id=rule.technique_id,
            tactic=rule.tactic,
            sub_technique_id=rule.sub_technique_id,
            coverage_state="rule_only",
        )
    except Exception:
        pass  # Non-critical


# ── Cache invalidation ────────────────────────────────────────────────────────

def _invalidate_mapper_cache() -> None:
    """Invalidate the ATT&CK mapper's in-process TTL cache after any rule write."""
    try:
        from mantis_cti.modules.mapping.attack import invalidate_cache
        invalidate_cache()
    except Exception:
        pass
