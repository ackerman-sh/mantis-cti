from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


def utc_now() -> datetime:
    return datetime.now(UTC)


# ── Seed / Source ─────────────────────────────────────────────────────────────

@dataclass(slots=True)
class SeedSource:
    url: str
    platform_type: str
    capture_method: str = "manual_seed"
    tags: tuple[str, ...] = ()


@dataclass(slots=True)
class SourceRecord:
    id: int | None
    url: str
    platform_type: str
    capture_method: str = "manual_seed"
    tags: tuple[str, ...] = ()
    description: str = ""
    trusted: bool = False
    enabled: bool = True
    # governance / scheduling (loaded from DB when needed)
    owner: str = ""
    trust_level: str = "unknown"
    retention_class: str = "standard"
    schedule_cron: str = ""
    priority_class: str = "normal"
    concurrency_class: str = "default"
    paused: bool = False
    scope_rules: dict[str, Any] = field(default_factory=dict)
    archived: bool = False
    last_run_at: datetime | None = None
    consecutive_failures: int = 0
    last_error_msg: str = ""


# ── Raw / Collected Artifacts ─────────────────────────────────────────────────

@dataclass(slots=True)
class RawArtifact:
    source: SeedSource
    content: str
    content_type: str = "text/plain"
    observed_at: datetime = field(default_factory=utc_now)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class CrawlRecord:
    source_id: int | None
    url: str
    final_url: str
    status_code: int
    content_type: str
    observed_at: datetime = field(default_factory=utc_now)
    headers: dict[str, Any] = field(default_factory=dict)
    har_data: dict[str, Any] | None = None


@dataclass(slots=True)
class CollectedDocument:
    source_id: int | None
    source_url: str
    final_url: str
    content_type: str
    content_hash: str = ""
    title: str = ""
    body_excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    request_analysis: dict[str, Any] = field(default_factory=dict)
    observed_at: datetime = field(default_factory=utc_now)
    har_data: dict[str, Any] | None = None


# ── Extracted Artifacts ───────────────────────────────────────────────────────

@dataclass(slots=True)
class ExtractedArtifacts:
    urls: list[str] = field(default_factory=list)
    onion_links: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    subdomain_candidates: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    crypto_addresses: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    credential_terms: list[str] = field(default_factory=list)
    encoded_strings: list[str] = field(default_factory=list)
    pgp_blocks: list[str] = field(default_factory=list)


@dataclass(slots=True)
class NormalizedArtifact:
    raw: RawArtifact
    normalized_text: str
    deobfuscated_text: str
    extracted: ExtractedArtifacts
    # Evidence-aware text variants (populated by normalization pipeline)
    ocr_text: str = ""
    translated_text: str = ""
    analyst_corrected_text: str = ""


# ── Triage & Scoring ──────────────────────────────────────────────────────────

@dataclass(slots=True)
class TriageAssessment:
    score: int
    priority: str
    reasons: list[str] = field(default_factory=list)


# ── ATT&CK Mapping (extended for evidence-based mapping) ─────────────────────

@dataclass(slots=True)
class AttackMapping:
    tactic: str
    technique_id: str
    technique_name: str
    evidence: str  # kept for backward compat; equals evidence_span or matched keyword
    # Extended fields (default empty for backward compat)
    sub_technique_id: str = ""
    att_ck_version: str = "v18.1"
    evidence_span: str = ""
    confidence: float = 1.0
    mapping_method: str = "keyword"  # keyword|token|regex|field_scoped|weighted|analyst
    analyst_override: bool = False


# ── ATT&CK Rule (DB-backed) ───────────────────────────────────────────────────

@dataclass
class AttackRule:
    """Single ATT&CK detection rule — DB-backed, replacing flat JSON file."""
    tactic: str
    technique_id: str
    technique_name: str
    keywords: list[str] = field(default_factory=list)
    enabled: bool = True
    # New fields
    id: int | None = None
    sub_technique_id: str = ""
    att_ck_version: str = "v18.1"
    rule_type: str = "keyword"       # keyword|token|regex|field_scoped|weighted
    regex_pattern: str = ""
    field_scope: str = ""            # '' = full text; 'domains'|'emails' etc.
    weight: float = 1.0
    test_inputs: list[str] = field(default_factory=list)
    staged: bool = False             # True = not yet published to live pipeline
    hit_count: int = 0
    owner: str = ""
    review_status: str = "pending"
    version: int = 1


# ── CTI Finding ───────────────────────────────────────────────────────────────

@dataclass(slots=True)
class CTIFinding:
    source_id: int | None
    source_url: str
    summary: str
    assessment: TriageAssessment
    artifacts: ExtractedArtifacts
    mappings: list[AttackMapping] = field(default_factory=list)
    # Provenance fields (populated when saved to DB)
    provenance_run_id: int | None = None
    document_id: int | None = None
    analysis_mode: str = "heuristic"   # heuristic|model_driven
    tlp: str = "TLP:AMBER"
    analysis_outputs: dict[str, Any] = field(default_factory=dict)


# ── Crawl Job ─────────────────────────────────────────────────────────────────

@dataclass
class CrawlJob:
    id: int | None
    source_id: int | None
    source_url: str
    mode: str = "scheduled"       # manual|scheduled|investigation
    triggered_by: str = "scheduler"
    status: str = "queued"        # queued|running|succeeded|failed|canceled
    priority: int = 5
    retry_count: int = 0
    transport_mode: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error_class: str = ""
    error_msg: str = ""
    created_at: datetime = field(default_factory=utc_now)


@dataclass
class CrawlJobStep:
    id: int | None
    job_id: int
    stage: str      # fetch|parse|analysis|mapping|url_intel|export
    status: str     # started|succeeded|failed|skipped
    duration_ms: int | None = None
    error_class: str = ""
    error_msg: str = ""
    retry_count: int = 0
    evidence_count: int = 0
    extra: dict[str, Any] = field(default_factory=dict)
    recorded_at: datetime = field(default_factory=utc_now)


# ── Source Run ────────────────────────────────────────────────────────────────

@dataclass
class SourceRun:
    id: int | None
    source_id: int | None
    source_url: str
    job_id: int | None = None
    status: str = "running"
    transport_mode: str = ""
    http_status: int | None = None
    content_type: str = ""
    content_hash: str = ""
    document_id: int | None = None
    finding_id: int | None = None
    error_class: str = ""
    error_msg: str = ""
    duration_ms: int | None = None
    evidence_count: int = 0
    started_at: datetime = field(default_factory=utc_now)
    finished_at: datetime | None = None


# ── Source Health ─────────────────────────────────────────────────────────────

@dataclass
class SourceHealth:
    source_id: int
    transport_health: str = "unknown"   # healthy|degraded|unhealthy|unknown
    fetch_health: str = "unknown"
    parse_health: str = "unknown"
    finding_yield: float = 0.0
    avg_latency_ms: int = 0
    last_http_status: int | None = None
    last_dom_render_status: str = ""
    tor_dependency_state: str = "unknown"
    last_successful_evidence_at: datetime | None = None
    last_run_at: datetime | None = None
    last_error_at: datetime | None = None
    last_error_msg: str = ""
    consecutive_failures: int = 0
    success_rate_7d: float = 0.0
    total_runs: int = 0
    total_successes: int = 0
    id: int | None = None


# ── Finding Evidence & Comments ───────────────────────────────────────────────

@dataclass
class FindingEvidence:
    finding_id: int
    evidence_type: str = "heuristic"   # heuristic|model_driven|analyst
    raw_text: str = ""
    normalized_text: str = ""
    deobfuscated_text: str = ""
    ocr_text: str = ""
    translated_text: str = ""
    analyst_corrected: str = ""
    confidence: float = 1.0
    source_artifact_ref: str = ""
    run_id: int | None = None
    artifact_ref_id: int | None = None
    id: int | None = None


@dataclass
class FindingComment:
    finding_id: int
    body: str
    author: str = "analyst"
    created_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── Cases & Tasks ─────────────────────────────────────────────────────────────

@dataclass
class Case:
    title: str
    description: str = ""
    status: str = "open"         # open|in_progress|resolved|closed
    severity: str = "medium"     # critical|high|medium|low|info
    owner: str = ""
    tlp: str = "TLP:AMBER"
    tags: list[str] = field(default_factory=list)
    related_finding_ids: list[int] = field(default_factory=list)
    related_ioc_ids: list[int] = field(default_factory=list)
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    closed_at: datetime | None = None
    id: int | None = None


@dataclass
class CaseTask:
    case_id: int
    title: str
    status: str = "todo"   # todo|in_progress|done
    assignee: str = ""
    notes: str = ""
    due_at: datetime | None = None
    created_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── Model Registry ────────────────────────────────────────────────────────────

@dataclass
class ModelRegistryEntry:
    model_name: str
    category: str = "unknown"    # nlp|ner|vision|embedding|other
    disk_path: str = ""
    disk_size_bytes: int = 0
    estimated_ram_bytes: int = 0
    enabled: bool = False
    warmed: bool = False
    active: bool = False
    failed: bool = False
    owner: str = ""
    last_inference_at: datetime | None = None
    last_failure_at: datetime | None = None
    last_failure_msg: str = ""
    id: int | None = None


@dataclass
class ModelRuntimeStats:
    model_id: int
    avg_latency_ms: float = 0.0
    p99_latency_ms: float = 0.0
    throughput_rps: float = 0.0
    error_count: int = 0
    total_inferences: int = 0
    cache_hit_count: int = 0
    queue_depth: int = 0
    recorded_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── Connectors ────────────────────────────────────────────────────────────────

@dataclass
class ConnectorRun:
    connector_id: int
    status: str = "pending"    # pending|sent|failed|dry_run
    finding_id: int | None = None
    alert_id: int | None = None
    payload_size: int = 0
    duration_ms: int | None = None
    error_msg: str = ""
    is_dry_run: bool = False
    created_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── Alert Domain ─────────────────────────────────────────────────────────────

@dataclass
class Alert:
    finding_id: int
    title: str
    description: str = ""
    source_id: int | None = None
    severity: str = "medium"
    priority: str = "medium"
    confidence: float | None = None
    status: str = "open"     # open|acknowledged|resolved|suppressed
    dedup_key: str = ""
    rule_name: str = ""
    assigned_to: str = ""
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    id: int | None = None


@dataclass
class AlertEvent:
    alert_id: int
    event_type: str
    actor: str = "system"
    note: str = ""
    created_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── Audit Event ───────────────────────────────────────────────────────────────

@dataclass
class AuditEvent:
    action: str
    actor: str = "system"
    entity_type: str = ""
    entity_id: int | None = None
    before_state: dict[str, Any] | None = None
    after_state: dict[str, Any] | None = None
    reason: str = ""
    ip_addr: str = ""
    occurred_at: datetime = field(default_factory=utc_now)
    id: int | None = None


# ── URL Intel Record (extended) ───────────────────────────────────────────────

@dataclass
class UrlIntelRecord:
    """URL intelligence database record — persistent across collections."""
    url: str
    domain: str
    is_onion: bool = False
    platform_type: str = "unknown"
    status: str = "unknown"                # active|offline|unknown
    reputation_score: float = 0.0          # 0.0 = clean, 1.0 = malicious
    threat_categories: list[str] = field(default_factory=list)
    associated_finding_ids: list[int] = field(default_factory=list)
    associated_ips: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    times_seen: int = 1
    first_seen: datetime = field(default_factory=utc_now)
    last_seen: datetime = field(default_factory=utc_now)
    embedding: list[float] | None = None
    id: int | None = None
    # Extended fields
    asset_type: str = "url"              # url|domain|onion|ip|email|hash
    sightings_count: int = 1
    source_count: int = 1
    screenshot_available: bool = False
    maliciousness_confidence: float = 0.0
    enrichment_status: str = "pending"   # pending|enriched|failed
    analyst_status: str = "unchecked"    # unchecked|reviewed|confirmed|fp
    suppresslisted: bool = False
    allowlisted: bool = False
    related_cases: list[int] = field(default_factory=list)

    @property
    def url_hash(self) -> str:
        return hashlib.sha256(self.url.encode()).hexdigest()


# ── STIX-like Bundle ──────────────────────────────────────────────────────────

@dataclass(slots=True)
class StixLikeBundle:
    generated_at: datetime
    objects: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "bundle",
            "generated_at": self.generated_at.isoformat(),
            "objects": self.objects,
        }

    def serialize(self) -> str:
        import json
        return json.dumps(self.to_dict(), default=str)


# ── STIX Object Builders ──────────────────────────────────────────────────────

def finding_to_stix_objects(finding: CTIFinding) -> list[dict[str, Any]]:
    objects: list[dict[str, Any]] = [
        {
            "type": "x-mantis-finding",
            "source_url": finding.source_url,
            "summary": finding.summary,
            "score": finding.assessment.score,
            "priority": finding.assessment.priority,
            "reasons": finding.assessment.reasons,
            "tlp": finding.tlp,
            "analysis_mode": finding.analysis_mode,
        }
    ]
    for field_name, value in asdict(finding.artifacts).items():
        if not value:
            continue
        objects.append({
            "type": "x-mantis-artifact",
            "artifact_type": field_name,
            "value": value,
        })
    for mapping in finding.mappings:
        objects.append({
            "type": "attack-pattern",
            "tactic": mapping.tactic,
            "technique_id": mapping.technique_id,
            "sub_technique_id": mapping.sub_technique_id,
            "technique_name": mapping.technique_name,
            "att_ck_version": mapping.att_ck_version,
            "evidence": mapping.evidence,
            "evidence_span": mapping.evidence_span,
            "confidence": mapping.confidence,
            "mapping_method": mapping.mapping_method,
        })
    return objects
