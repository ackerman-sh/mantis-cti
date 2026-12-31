"""
MANTIS-CTI STIX 2.1 Export Layer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Builds production-grade STIX 2.1 bundles from structured DB entities.

Supports:
  - ``identity``         — MANTIS-CTI tool identity + source identities
  - ``indicator``        — IP, domain, onion, hash, email, wallet, CVE patterns
  - ``observed-data``    — Raw URL/onion observation with first/last seen
  - ``attack-pattern``   — ATT&CK techniques aligned to v18.1
  - ``report``           — Per-finding report object with full provenance
  - ``relationship``     — indicator → attack-pattern (``indicates``)
  - ``marking-definition`` — TLP:RED / AMBER / GREEN / CLEAR markings
  - Custom ``x_mantis_*`` properties on every object

All technique external references include:
  - ``source_name``: "mitre-attack"
  - ``external_id``:  e.g. "T1566.001"
  - ``url``: mitre.org link (ATT&CK v18.1 base URL)

Bundle deduplication: identical technique IDs produce one attack-pattern object.
"""
from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import stix2
from stix2 import (
    AttackPattern,
    Bundle,
    Identity,
    Indicator,
    MarkingDefinition,
    ObservedData,
    Relationship,
    Report,
)

from mantis_cti.models.artifacts import CTIFinding, AttackMapping

# STIX 2.1 namespace UUID (OASIS-defined)
_STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

logger = logging.getLogger(__name__)

# ── ATT&CK base URL (v18.1) ───────────────────────────────────────────────────
_ATTCK_URL_BASE = "https://attack.mitre.org/techniques/"
_ATTCK_VERSION = "v18.1"

# ── MANTIS-CTI tool identity (module-level singleton) ─────────────────────────
_MANTIS_IDENTITY = Identity(
    name="MANTIS-CTI",
    identity_class="system",
    description=(
        "MANTIS-CTI is an evasion-resistant cyber threat intelligence platform "
        "for dark web and surface web collection, structured extraction, and "
        f"MITRE ATT&CK mapping ({_ATTCK_VERSION})."
    ),
)

# ── TLP marking definitions (STIX 2.1 standard) ──────────────────────────────
_TLP_MARKINGS: dict[str, MarkingDefinition] = {
    "TLP:CLEAR": stix2.TLP_WHITE,   # STIX 2.1: TLP:CLEAR maps to TLP_WHITE
    "TLP:GREEN": stix2.TLP_GREEN,
    "TLP:AMBER": stix2.TLP_AMBER,
    "TLP:RED":   stix2.TLP_RED,
}


def _get_tlp_marking(tlp: str | None) -> MarkingDefinition:
    return _TLP_MARKINGS.get(tlp or "TLP:AMBER", stix2.TLP_AMBER)


def _ts(iso: str | None = None) -> datetime:
    """Parse an ISO timestamp or return utc-now."""
    if iso:
        try:
            return datetime.fromisoformat(iso.replace("Z", "+00:00"))
        except Exception:
            pass
    return datetime.now(UTC)


def _stix_id(prefix: str, seed: str) -> str:
    """
    Generate a deterministic STIX 2.1 identifier using UUID v5.
    Same seed always produces the same ID — enables bundle deduplication.
    Format: <type>--<uuid5>
    """
    u = uuid.uuid5(_STIX_NAMESPACE, seed)
    return f"{prefix}--{u}"


# ── Indicator build helpers ───────────────────────────────────────────────────

def _indicator_for_ip(ip: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    """Build a STIX Indicator for an IP address (v4 or v6 heuristic)."""
    ip = ip.strip()
    if not ip:
        return None
    # Simple heuristic: if it contains ':' it is IPv6
    if ":" in ip:
        pattern = f"[ipv6-addr:value = '{ip}']"
        name = f"IPv6: {ip}"
    else:
        pattern = f"[ipv4-addr:value = '{ip}']"
        name = f"IPv4: {ip}"
    try:
        return Indicator(
            id=_stix_id("indicator", f"ip:{ip}"),
            name=name,
            pattern=pattern,
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            labels=["malicious-activity"],
            custom_properties={"x_mantis_ioc_type": "ip"},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping IP indicator {ip!r}: {exc}")
        return None


def _indicator_for_domain(domain: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    domain = domain.strip().lower()
    if not domain or len(domain) < 3:
        return None
    try:
        return Indicator(
            id=_stix_id("indicator", f"domain:{domain}"),
            name=f"Domain: {domain}",
            pattern=f"[domain-name:value = '{domain}']",
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            labels=["malicious-activity"],
            custom_properties={"x_mantis_ioc_type": "domain"},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping domain indicator {domain!r}: {exc}")
        return None


def _indicator_for_onion(onion: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    onion = onion.strip().lower()
    if not onion:
        return None
    try:
        return Indicator(
            id=_stix_id("indicator", f"onion:{onion}"),
            name=f"Onion: {onion}",
            pattern=f"[url:value LIKE '%{onion}%']",
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            labels=["malicious-activity"],
            custom_properties={"x_mantis_ioc_type": "onion", "x_mantis_network": "tor"},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping onion indicator {onion!r}: {exc}")
        return None


def _indicator_for_hash(hash_val: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    hash_val = hash_val.strip().lower()
    if not hash_val:
        return None
    # Guess hash type by length
    hash_type_map = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
    h_type = hash_type_map.get(len(hash_val), "SHA-256")
    try:
        return Indicator(
            id=_stix_id("indicator", f"hash:{hash_val}"),
            name=f"{h_type} Hash",
            pattern=f"[file:hashes.'{h_type}' = '{hash_val}']",
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            labels=["malicious-activity"],
            custom_properties={"x_mantis_ioc_type": "hash", "x_mantis_hash_type": h_type},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping hash indicator {hash_val!r}: {exc}")
        return None


def _indicator_for_email(email: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    email = email.strip().lower()
    if not email or "@" not in email:
        return None
    try:
        return Indicator(
            id=_stix_id("indicator", f"email:{email}"),
            name=f"Email: {email}",
            pattern=f"[email-addr:value = '{email}']",
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            custom_properties={"x_mantis_ioc_type": "email"},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping email indicator {email!r}: {exc}")
        return None


def _indicator_for_cve(cve: str, tlp: MarkingDefinition, identity_id: str) -> Indicator | None:
    cve = cve.strip().upper()
    if not cve.startswith("CVE-"):
        return None
    try:
        return Indicator(
            id=_stix_id("indicator", f"cve:{cve}"),
            name=cve,
            pattern=f"[vulnerability:name = '{cve}']",
            pattern_type="stix",
            valid_from=datetime.now(UTC),
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            labels=["malicious-activity"],
            custom_properties={"x_mantis_ioc_type": "cve"},
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping CVE indicator {cve!r}: {exc}")
        return None


# ── ATT&CK pattern builder ────────────────────────────────────────────────────

def _attack_pattern_for_mapping(
    mapping: AttackMapping,
    tlp: MarkingDefinition,
    identity_id: str,
    technique_cache: dict[str, AttackPattern],
) -> AttackPattern | None:
    """
    Build (or retrieve from cache) a STIX AttackPattern for a technique mapping.
    Deduplicates by technique_id so the bundle stays clean.
    """
    tid = (mapping.technique_id or "").strip()
    if not tid:
        return None
    if tid in technique_cache:
        return technique_cache[tid]

    # Build the MITRE ATT&CK URL
    url = _ATTCK_URL_BASE + tid.replace(".", "/")

    ext_refs = [
        {
            "source_name": "mitre-attack",
            "external_id": tid,
            "url": url,
        }
    ]

    custom: dict[str, Any] = {
        "x_mantis_att_ck_version": mapping.att_ck_version or _ATTCK_VERSION,
    }
    if mapping.tactic:
        custom["x_mitre_tactic"] = mapping.tactic
    if getattr(mapping, "sub_technique_id", None):
        custom["x_mitre_sub_technique_id"] = mapping.sub_technique_id
    if getattr(mapping, "confidence", None) is not None:
        custom["x_mantis_mapping_confidence"] = float(mapping.confidence)
    if getattr(mapping, "mapping_method", None):
        custom["x_mantis_mapping_method"] = mapping.mapping_method

    try:
        ap = AttackPattern(
            id=_stix_id("attack-pattern", f"attck:{tid}"),
            name=mapping.technique_name or tid,
            description=getattr(mapping, "evidence", None) or getattr(mapping, "evidence_span", None) or "",
            external_references=ext_refs,
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            custom_properties=custom,
            allow_custom=True,
        )
        technique_cache[tid] = ap
        return ap
    except Exception as exc:
        logger.debug(f"[STIX] Skipping attack-pattern {tid!r}: {exc}")
        return None


# ── Observed-data builder ─────────────────────────────────────────────────────

def _observed_data_for_finding(
    finding: "CTIFinding | dict[str, Any]",
    tlp: MarkingDefinition,
    identity_id: str,
) -> ObservedData | None:
    """Build a STIX ObservedData object capturing the raw URL observation."""
    # Support both dataclass and dict (from DB row)
    if isinstance(finding, dict):
        url = finding.get("source_url", "")
        created_at = finding.get("created_at")
    else:
        url = getattr(finding, "source_url", "")
        created_at = getattr(finding, "created_at", None)

    if not url:
        return None

    first_observed = _ts(str(created_at) if created_at else None)
    try:
        return ObservedData(
            id=_stix_id("observed-data", f"obs:{url}:{first_observed.isoformat()}"),
            first_observed=first_observed,
            last_observed=first_observed,
            number_observed=1,
            objects={"0": {"type": "url", "value": url}},
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
        )
    except Exception as exc:
        logger.debug(f"[STIX] Skipping observed-data for {url!r}: {exc}")
        return None


# ── Main public APIs ──────────────────────────────────────────────────────────

def build_stix2_objects(
    finding: "CTIFinding | dict[str, Any]",
    *,
    technique_cache: dict[str, AttackPattern] | None = None,
) -> list[Any]:
    """
    Build a list of STIX 2.1 objects for a single finding.

    ``finding`` may be a CTIFinding dataclass (legacy pipeline path)
    or a ``dict`` of DB row fields (new API path).

    ``technique_cache`` is shared across multiple findings to avoid
    duplicating attack-pattern objects in bundle output.
    """
    if technique_cache is None:
        technique_cache = {}

    objects: list[Any] = [_MANTIS_IDENTITY]

    # ── Resolve fields from dict or dataclass ─────────────────────────────────
    if isinstance(finding, dict):
        tlp_label = finding.get("tlp", "TLP:AMBER")
        source_url = finding.get("source_url", "")
        summary = finding.get("summary", "")
        score = finding.get("score", 0)
        priority = finding.get("priority", "medium")
        run_id = finding.get("provenance_run_id")
        doc_id = finding.get("document_id")
        analysis_mode = finding.get("analysis_mode", "heuristic")
        tlp_str = finding.get("tlp", "TLP:AMBER")
        mappings: list[Any] = finding.get("mappings") or []
        artifacts_dict: dict = finding.get("artifacts") or {}
        ip_addresses: list[str] = artifacts_dict.get("ip_addresses") or []
        domains: list[str] = artifacts_dict.get("domains") or []
        onion_links: list[str] = artifacts_dict.get("onion_links") or []
        hashes: list[str] = artifacts_dict.get("hashes") or []
        emails: list[str] = artifacts_dict.get("emails") or []
        cve_ids: list[str] = artifacts_dict.get("cve_ids") or []
        created_at = finding.get("created_at")
    else:
        tlp_label = getattr(finding, "tlp", "TLP:AMBER")
        source_url = finding.source_url
        summary = finding.summary
        score = getattr(finding, "score", getattr(getattr(finding, "assessment", None), "score", 0))
        priority = getattr(finding, "priority", getattr(getattr(finding, "assessment", None), "priority", "medium"))
        run_id = getattr(finding, "provenance_run_id", None)
        doc_id = getattr(finding, "document_id", None)
        analysis_mode = getattr(finding, "analysis_mode", "heuristic")
        tlp_str = tlp_label
        mappings = getattr(finding, "mappings", []) or []
        artifacts = getattr(finding, "artifacts", None)
        ip_addresses = getattr(artifacts, "ip_addresses", []) if artifacts else []
        domains = getattr(artifacts, "domains", []) if artifacts else []
        onion_links = getattr(artifacts, "onion_links", []) if artifacts else []
        hashes = getattr(artifacts, "hashes", []) if artifacts else []
        emails = getattr(artifacts, "emails", []) if artifacts else []
        cve_ids = getattr(artifacts, "cve_ids", getattr(artifacts, "cves", [])) if artifacts else []
        created_at = getattr(finding, "created_at", None)

    tlp = _get_tlp_marking(tlp_label)
    identity_id = _MANTIS_IDENTITY.id
    indicators: list[Indicator] = []

    # ── Observed data ─────────────────────────────────────────────────────────
    obs = _observed_data_for_finding(finding, tlp, identity_id)
    if obs:
        objects.append(obs)

    # ── IOC indicators ────────────────────────────────────────────────────────
    for ip in ip_addresses:
        ind = _indicator_for_ip(ip, tlp, identity_id)
        if ind:
            indicators.append(ind)

    for domain in domains:
        ind = _indicator_for_domain(domain, tlp, identity_id)
        if ind:
            indicators.append(ind)

    for onion in onion_links:
        ind = _indicator_for_onion(onion, tlp, identity_id)
        if ind:
            indicators.append(ind)

    for h in hashes:
        ind = _indicator_for_hash(h, tlp, identity_id)
        if ind:
            indicators.append(ind)

    for email in emails:
        ind = _indicator_for_email(email, tlp, identity_id)
        if ind:
            indicators.append(ind)

    for cve in cve_ids:
        ind = _indicator_for_cve(cve, tlp, identity_id)
        if ind:
            indicators.append(ind)

    objects.extend(indicators)

    # ── ATT&CK patterns + relationships ──────────────────────────────────────
    attack_patterns: list[AttackPattern] = []
    # mappings may be dicts (from DB JSON) or AttackMapping dataclasses
    for m in mappings:
        if isinstance(m, dict):
            # Construct a minimal object with the fields we need
            from types import SimpleNamespace
            m_obj = SimpleNamespace(
                technique_id=m.get("technique_id", ""),
                technique_name=m.get("technique_name", ""),
                tactic=m.get("tactic", ""),
                evidence=m.get("evidence_span") or m.get("evidence", ""),
                evidence_span=m.get("evidence_span", ""),
                att_ck_version=m.get("att_ck_version", _ATTCK_VERSION),
                sub_technique_id=m.get("sub_technique_id"),
                confidence=m.get("confidence"),
                mapping_method=m.get("mapping_method"),
            )
        else:
            m_obj = m

        ap = _attack_pattern_for_mapping(m_obj, tlp, identity_id, technique_cache)
        if ap:
            attack_patterns.append(ap)
            # Relationship: each indicator → attack-pattern (indicates)
            for ind in indicators:
                try:
                    rel = Relationship(
                        id=_stix_id("relationship", f"rel:{ind.id}:{ap.id}"),
                        relationship_type="indicates",
                        source_ref=ind.id,
                        target_ref=ap.id,
                        created_by_ref=identity_id,
                        object_marking_refs=[tlp],
                    )
                    objects.append(rel)
                except Exception:
                    pass

    objects.extend(attack_patterns)

    # ── Report ────────────────────────────────────────────────────────────────
    all_ref_ids = (
        [obs.id] if obs else []
    ) + [i.id for i in indicators] + [ap.id for ap in attack_patterns]

    if not all_ref_ids:
        all_ref_ids = [identity_id]

    custom_props: dict[str, Any] = {
        "x_mantis_score": score,
        "x_mantis_priority": priority,
        "x_mantis_analysis_mode": analysis_mode,
        "x_mantis_att_ck_version": _ATTCK_VERSION,
    }
    if run_id:
        custom_props["x_mantis_run_id"] = str(run_id)
    if doc_id:
        custom_props["x_mantis_document_id"] = str(doc_id)

    try:
        report_ts = _ts(str(created_at) if created_at else None)
        report = Report(
            id=_stix_id("report", f"report:{source_url}:{report_ts.isoformat()}"),
            name=f"MANTIS-CTI Finding: {source_url}",
            description=summary or "",
            published=report_ts,
            object_refs=all_ref_ids,
            created_by_ref=identity_id,
            object_marking_refs=[tlp],
            allow_custom=True,
            custom_properties=custom_props,
        )
        objects.append(report)
    except Exception as exc:
        logger.warning(f"[STIX] Could not build report for {source_url!r}: {exc}")

    return objects


def build_bundle(
    findings: list["CTIFinding | dict[str, Any]"],
) -> Bundle:
    """
    Build a deduplicated STIX 2.1 Bundle from a list of findings.
    Technique objects are shared across findings; all other objects are per-finding.
    """
    all_objects: list[Any] = []
    technique_cache: dict[str, AttackPattern] = {}
    seen_ids: set[str] = set()

    for finding in findings:
        for obj in build_stix2_objects(finding, technique_cache=technique_cache):
            if obj.id not in seen_ids:
                all_objects.append(obj)
                seen_ids.add(obj.id)

    return Bundle(objects=all_objects, allow_custom=True)


def save_bundle(bundle: Bundle, path: str | Path) -> None:
    """Serialize a STIX bundle to a JSON file."""
    Path(path).write_text(bundle.serialize(indent=2), encoding="utf-8")
    logger.info(f"[STIX] Bundle saved → {path}")


def bundle_to_dict(bundle: Bundle) -> dict[str, Any]:
    """Return bundle as a plain Python dict (for JSON API responses)."""
    import json
    return json.loads(bundle.serialize())


def publish_to_taxii(
    bundle: Bundle,
    collection_url: str,
    username: str = "",
    password: str = "",
) -> None:
    """Push bundle to a TAXII 2.1 collection."""
    from taxii2client.v21 import Collection
    kwargs: dict[str, str] = {}
    if username and password:
        kwargs["user"] = username
        kwargs["password"] = password
    collection = Collection(collection_url, **kwargs)
    collection.add_objects(bundle)
    logger.info(f"[STIX] Bundle published to TAXII: {collection_url}")
