from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import asdict
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import psycopg

from mantis_cti.config import PostgresConfig
from mantis_cti.models import Alert, CTIFinding, CollectedDocument, CrawlRecord, SourceRecord, UrlIntelRecord


SCHEMA_SQL = """
-- ── Existing tables (preserved exactly) ──────────────────────────────────────

CREATE TABLE IF NOT EXISTS seed_sources (
    id             BIGSERIAL PRIMARY KEY,
    url            TEXT NOT NULL UNIQUE,
    platform_type  TEXT NOT NULL,
    capture_method TEXT NOT NULL DEFAULT 'manual_seed',
    tags           JSONB NOT NULL DEFAULT '[]'::jsonb,
    description    TEXT NOT NULL DEFAULT '',
    trusted        BOOLEAN NOT NULL DEFAULT FALSE,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS crawl_records (
    id           BIGSERIAL PRIMARY KEY,
    source_id    BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    url          TEXT NOT NULL,
    final_url    TEXT NOT NULL,
    status_code  INTEGER NOT NULL,
    content_type TEXT NOT NULL,
    observed_at  TIMESTAMPTZ NOT NULL,
    headers      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS findings (
    id         BIGSERIAL PRIMARY KEY,
    source_id  BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    source_url TEXT NOT NULL,
    summary    TEXT NOT NULL,
    score      INTEGER NOT NULL,
    priority   TEXT NOT NULL,
    reasons    JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifacts  JSONB NOT NULL DEFAULT '{}'::jsonb,
    mappings   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS collected_documents (
    id               BIGSERIAL PRIMARY KEY,
    source_id        BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    source_url       TEXT NOT NULL,
    final_url        TEXT NOT NULL,
    content_type     TEXT NOT NULL,
    content_hash     TEXT NOT NULL DEFAULT '',
    title            TEXT NOT NULL DEFAULT '',
    body_excerpt     TEXT NOT NULL DEFAULT '',
    metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_analysis JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS url_intel (
    id                     BIGSERIAL PRIMARY KEY,
    url                    TEXT NOT NULL UNIQUE,
    url_hash               TEXT NOT NULL,
    domain                 TEXT NOT NULL,
    is_onion               BOOLEAN NOT NULL DEFAULT FALSE,
    platform_type          TEXT NOT NULL DEFAULT 'unknown',
    status                 TEXT NOT NULL DEFAULT 'unknown',
    reputation_score       FLOAT NOT NULL DEFAULT 0.0,
    threat_categories      JSONB NOT NULL DEFAULT '[]'::jsonb,
    associated_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    associated_ips         JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags                   JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes                  TEXT NOT NULL DEFAULT '',
    times_seen             INTEGER NOT NULL DEFAULT 1,
    first_seen             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    embedding              JSONB DEFAULT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Idempotent column additions on existing tables ────────────────────────────

ALTER TABLE crawl_records ADD COLUMN IF NOT EXISTS source_id BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source_id BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS acknowledged BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE collected_documents ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE collected_documents ALTER COLUMN source_id DROP NOT NULL;

-- seed_sources governance/scheduling columns
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT '';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS trust_level TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS retention_class TEXT NOT NULL DEFAULT 'standard';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS schedule_cron TEXT NOT NULL DEFAULT '';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS priority_class TEXT NOT NULL DEFAULT 'normal';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS concurrency_class TEXT NOT NULL DEFAULT 'default';
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS paused BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS scope_rules JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE seed_sources ADD COLUMN IF NOT EXISTS archived BOOLEAN NOT NULL DEFAULT FALSE;

-- findings provenance + governance columns
ALTER TABLE findings ADD COLUMN IF NOT EXISTS provenance_run_id BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS document_id BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_quality TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS tlp TEXT NOT NULL DEFAULT 'TLP:AMBER';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS requires_review BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS assigned_to TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS suppressed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS case_id BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS analysis_mode TEXT NOT NULL DEFAULT 'heuristic';

-- url_intel enrichment columns
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS asset_type TEXT NOT NULL DEFAULT 'url';
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS sightings_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS source_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS screenshot_available BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS maliciousness_confidence FLOAT NOT NULL DEFAULT 0.0;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS enrichment_status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS analyst_status TEXT NOT NULL DEFAULT 'unchecked';
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS suppresslisted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS allowlisted BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE url_intel ADD COLUMN IF NOT EXISTS related_cases JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_url_intel_domain      ON url_intel(domain);
CREATE INDEX IF NOT EXISTS idx_url_intel_reputation  ON url_intel(reputation_score DESC);
CREATE INDEX IF NOT EXISTS idx_url_intel_onion       ON url_intel(is_onion) WHERE is_onion = TRUE;
CREATE INDEX IF NOT EXISTS idx_url_intel_status      ON url_intel(status);
CREATE INDEX IF NOT EXISTS idx_url_intel_asset_type  ON url_intel(asset_type);

-- ── ATT&CK Rules (DB-backed; replaces flat attack_rules.json) ────────────────

CREATE TABLE IF NOT EXISTS attack_rules (
    id               BIGSERIAL PRIMARY KEY,
    tactic           TEXT NOT NULL,
    technique_id     TEXT NOT NULL,
    sub_technique_id TEXT NOT NULL DEFAULT '',
    technique_name   TEXT NOT NULL,
    att_ck_version   TEXT NOT NULL DEFAULT 'v18.1',
    rule_type        TEXT NOT NULL DEFAULT 'keyword',
    keywords         JSONB NOT NULL DEFAULT '[]'::jsonb,
    regex_pattern    TEXT NOT NULL DEFAULT '',
    field_scope      TEXT NOT NULL DEFAULT '',
    weight           FLOAT NOT NULL DEFAULT 1.0,
    test_inputs      JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    staged           BOOLEAN NOT NULL DEFAULT FALSE,
    hit_count        BIGINT NOT NULL DEFAULT 0,
    owner            TEXT NOT NULL DEFAULT '',
    last_reviewed_at TIMESTAMPTZ,
    review_status    TEXT NOT NULL DEFAULT 'pending',
    version          INTEGER NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_attack_rules_technique ON attack_rules(technique_id);
CREATE INDEX IF NOT EXISTS idx_attack_rules_enabled   ON attack_rules(enabled) WHERE enabled = TRUE;

-- ── Crawl Jobs & Step Events ──────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS crawl_jobs (
    id             BIGSERIAL PRIMARY KEY,
    source_id      BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    mode           TEXT NOT NULL DEFAULT 'scheduled',
    triggered_by   TEXT NOT NULL DEFAULT 'scheduler',
    status         TEXT NOT NULL DEFAULT 'queued',
    priority       INTEGER NOT NULL DEFAULT 5,
    retry_count    INTEGER NOT NULL DEFAULT 0,
    transport_mode TEXT NOT NULL DEFAULT '',
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    error_class    TEXT NOT NULL DEFAULT '',
    error_msg      TEXT NOT NULL DEFAULT '',
    result         JSONB NOT NULL DEFAULT '{}'::jsonb,
    profile        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_crawl_jobs_source  ON crawl_jobs(source_id);
CREATE INDEX IF NOT EXISTS idx_crawl_jobs_status  ON crawl_jobs(status);
CREATE INDEX IF NOT EXISTS idx_crawl_jobs_created ON crawl_jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS crawl_job_steps (
    id             BIGSERIAL PRIMARY KEY,
    job_id         BIGINT NOT NULL REFERENCES crawl_jobs(id) ON DELETE CASCADE,
    stage          TEXT NOT NULL,
    status         TEXT NOT NULL,
    duration_ms    INTEGER,
    error_class    TEXT NOT NULL DEFAULT '',
    error_msg      TEXT NOT NULL DEFAULT '',
    retry_count    INTEGER NOT NULL DEFAULT 0,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    extra          JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_job_steps_job_id ON crawl_job_steps(job_id);

-- ── Source Runs & Health ──────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS source_runs (
    id             BIGSERIAL PRIMARY KEY,
    job_id         BIGINT REFERENCES crawl_jobs(id) ON DELETE SET NULL,
    source_id      BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    source_url     TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'running',
    transport_mode TEXT NOT NULL DEFAULT '',
    http_status    INTEGER,
    content_type   TEXT NOT NULL DEFAULT '',
    content_hash   TEXT NOT NULL DEFAULT '',
    document_id    BIGINT,
    finding_id     BIGINT,
    error_class    TEXT NOT NULL DEFAULT '',
    error_msg      TEXT NOT NULL DEFAULT '',
    duration_ms    INTEGER,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    profile        JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_source_runs_source ON source_runs(source_id);
CREATE INDEX IF NOT EXISTS idx_source_runs_job    ON source_runs(job_id);
ALTER TABLE crawl_jobs ADD COLUMN IF NOT EXISTS profile JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE source_runs ADD COLUMN IF NOT EXISTS profile JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS source_health (
    id                          BIGSERIAL PRIMARY KEY,
    source_id                   BIGINT NOT NULL REFERENCES seed_sources(id) ON DELETE CASCADE UNIQUE,
    transport_health            TEXT NOT NULL DEFAULT 'unknown',
    fetch_health                TEXT NOT NULL DEFAULT 'unknown',
    parse_health                TEXT NOT NULL DEFAULT 'unknown',
    finding_yield               FLOAT NOT NULL DEFAULT 0.0,
    avg_latency_ms              INTEGER NOT NULL DEFAULT 0,
    last_http_status            INTEGER,
    last_dom_render_status      TEXT NOT NULL DEFAULT '',
    tor_dependency_state        TEXT NOT NULL DEFAULT 'unknown',
    last_successful_evidence_at TIMESTAMPTZ,
    last_run_at                 TIMESTAMPTZ,
    last_error_at               TIMESTAMPTZ,
    last_error_msg              TEXT NOT NULL DEFAULT '',
    consecutive_failures        INTEGER NOT NULL DEFAULT 0,
    success_rate_7d             FLOAT NOT NULL DEFAULT 0.0,
    total_runs                  INTEGER NOT NULL DEFAULT 0,
    total_successes             INTEGER NOT NULL DEFAULT 0,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Crawl Frontier ────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS crawl_frontier (
    id              BIGSERIAL PRIMARY KEY,
    source_id       BIGINT REFERENCES seed_sources(id) ON DELETE CASCADE,
    url             TEXT NOT NULL,
    url_hash        TEXT NOT NULL UNIQUE,
    depth           INTEGER NOT NULL DEFAULT 0,
    is_onion        BOOLEAN NOT NULL DEFAULT FALSE,
    relevance_score FLOAT NOT NULL DEFAULT 0.0,
    status          TEXT NOT NULL DEFAULT 'pending',
    discovered_from TEXT NOT NULL DEFAULT '',
    retry_count     INTEGER NOT NULL DEFAULT 0,
    last_attempted  TIMESTAMPTZ,
    next_revisit    TIMESTAMPTZ,
    added_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_frontier_status   ON crawl_frontier(status);
CREATE INDEX IF NOT EXISTS idx_frontier_source   ON crawl_frontier(source_id);
CREATE INDEX IF NOT EXISTS idx_frontier_is_onion ON crawl_frontier(is_onion);

-- ── Crawl Artifacts (typed extracted items per run) ───────────────────────────

CREATE TABLE IF NOT EXISTS crawl_artifacts (
    id            BIGSERIAL PRIMARY KEY,
    run_id        BIGINT NOT NULL REFERENCES source_runs(id) ON DELETE CASCADE,
    artifact_type TEXT NOT NULL,
    value         TEXT NOT NULL,
    confidence    FLOAT NOT NULL DEFAULT 1.0,
    context_span  TEXT NOT NULL DEFAULT '',
    normalized    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_crawl_artifacts_run  ON crawl_artifacts(run_id);
CREATE INDEX IF NOT EXISTS idx_crawl_artifacts_type ON crawl_artifacts(artifact_type);

-- ── Attachments (screenshots, HAR, OCR) ──────────────────────────────────────

CREATE TABLE IF NOT EXISTS attachments (
    id              BIGSERIAL PRIMARY KEY,
    run_id          BIGINT REFERENCES source_runs(id) ON DELETE CASCADE,
    finding_id      BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    attachment_type TEXT NOT NULL,
    file_path       TEXT NOT NULL DEFAULT '',
    file_size_bytes BIGINT NOT NULL DEFAULT 0,
    mime_type       TEXT NOT NULL DEFAULT '',
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_attachments_run     ON attachments(run_id);
CREATE INDEX IF NOT EXISTS idx_attachments_finding ON attachments(finding_id);

-- ── Finding Evidence & Comments ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS finding_evidence (
    id                  BIGSERIAL PRIMARY KEY,
    finding_id          BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    run_id              BIGINT REFERENCES source_runs(id) ON DELETE SET NULL,
    artifact_ref_id     BIGINT REFERENCES crawl_artifacts(id) ON DELETE SET NULL,
    evidence_type       TEXT NOT NULL DEFAULT 'heuristic',
    raw_text            TEXT NOT NULL DEFAULT '',
    normalized_text     TEXT NOT NULL DEFAULT '',
    deobfuscated_text   TEXT NOT NULL DEFAULT '',
    ocr_text            TEXT NOT NULL DEFAULT '',
    translated_text     TEXT NOT NULL DEFAULT '',
    analyst_corrected   TEXT NOT NULL DEFAULT '',
    confidence          FLOAT NOT NULL DEFAULT 1.0,
    source_artifact_ref TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_finding_evidence_finding ON finding_evidence(finding_id);

CREATE TABLE IF NOT EXISTS finding_comments (
    id         BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    author     TEXT NOT NULL DEFAULT 'analyst',
    body       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Cases & Tasks ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS cases (
    id                  BIGSERIAL PRIMARY KEY,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'open',
    severity            TEXT NOT NULL DEFAULT 'medium',
    owner               TEXT NOT NULL DEFAULT '',
    tlp                 TEXT NOT NULL DEFAULT 'TLP:AMBER',
    tags                JSONB NOT NULL DEFAULT '[]'::jsonb,
    related_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    related_ioc_ids     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at           TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cases_status   ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_severity ON cases(severity);

CREATE TABLE IF NOT EXISTS case_tasks (
    id         BIGSERIAL PRIMARY KEY,
    case_id    BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'todo',
    assignee   TEXT NOT NULL DEFAULT '',
    due_at     TIMESTAMPTZ,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_case_tasks_case ON case_tasks(case_id);

-- ── Model Registry & Runtime Stats ───────────────────────────────────────────

CREATE TABLE IF NOT EXISTS model_registry (
    id                  BIGSERIAL PRIMARY KEY,
    model_name          TEXT NOT NULL UNIQUE,
    category            TEXT NOT NULL DEFAULT 'unknown',
    disk_path           TEXT NOT NULL DEFAULT '',
    disk_size_bytes     BIGINT NOT NULL DEFAULT 0,
    estimated_ram_bytes BIGINT NOT NULL DEFAULT 0,
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    warmed              BOOLEAN NOT NULL DEFAULT FALSE,
    active              BOOLEAN NOT NULL DEFAULT FALSE,
    failed              BOOLEAN NOT NULL DEFAULT FALSE,
    owner               TEXT NOT NULL DEFAULT '',
    last_inference_at   TIMESTAMPTZ,
    last_failure_at     TIMESTAMPTZ,
    last_failure_msg    TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_runtime_stats (
    id               BIGSERIAL PRIMARY KEY,
    model_id         BIGINT NOT NULL REFERENCES model_registry(id) ON DELETE CASCADE,
    avg_latency_ms   FLOAT NOT NULL DEFAULT 0.0,
    p99_latency_ms   FLOAT NOT NULL DEFAULT 0.0,
    throughput_rps   FLOAT NOT NULL DEFAULT 0.0,
    error_count      BIGINT NOT NULL DEFAULT 0,
    total_inferences BIGINT NOT NULL DEFAULT 0,
    cache_hit_count  BIGINT NOT NULL DEFAULT 0,
    queue_depth      INTEGER NOT NULL DEFAULT 0,
    recorded_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_model_stats_model ON model_runtime_stats(model_id);

-- ── Connectors & Connector Runs ───────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS connectors (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    connector_type   TEXT NOT NULL,
    config           JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    owner            TEXT NOT NULL DEFAULT '',
    last_run_at      TIMESTAMPTZ,
    last_success_at  TIMESTAMPTZ,
    last_failure_at  TIMESTAMPTZ,
    last_failure_msg TEXT NOT NULL DEFAULT '',
    pending_count    INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS connector_runs (
    id           BIGSERIAL PRIMARY KEY,
    connector_id BIGINT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
    finding_id   BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    alert_id     BIGINT,
    status       TEXT NOT NULL DEFAULT 'pending',
    payload_size INTEGER NOT NULL DEFAULT 0,
    duration_ms  INTEGER,
    error_msg    TEXT NOT NULL DEFAULT '',
    is_dry_run   BOOLEAN NOT NULL DEFAULT FALSE,
    trigger_type TEXT NOT NULL DEFAULT 'finding',
    trigger_id   BIGINT,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    run_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE connector_runs ADD COLUMN IF NOT EXISTS alert_id BIGINT;
ALTER TABLE connector_runs ADD COLUMN IF NOT EXISTS trigger_type TEXT NOT NULL DEFAULT 'finding';
ALTER TABLE connector_runs ADD COLUMN IF NOT EXISTS trigger_id BIGINT;
ALTER TABLE connector_runs ADD COLUMN IF NOT EXISTS payload_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connector_runs ADD COLUMN IF NOT EXISTS run_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
CREATE INDEX IF NOT EXISTS idx_connector_runs_connector ON connector_runs(connector_id);
CREATE INDEX IF NOT EXISTS idx_connector_runs_status    ON connector_runs(status);
CREATE INDEX IF NOT EXISTS idx_connector_runs_alert     ON connector_runs(alert_id);

-- ── Alerts ──────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS alerts (
    id              BIGSERIAL PRIMARY KEY,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    source_id       BIGINT REFERENCES seed_sources(id) ON DELETE SET NULL,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT 'medium',
    priority        TEXT NOT NULL DEFAULT 'medium',
    confidence      FLOAT,
    status          TEXT NOT NULL DEFAULT 'open',
    dedup_key       TEXT NOT NULL UNIQUE,
    rule_name       TEXT NOT NULL DEFAULT '',
    assigned_to     TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acknowledged_at TIMESTAMPTZ,
    resolved_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_alerts_status   ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority);
CREATE INDEX IF NOT EXISTS idx_alerts_finding  ON alerts(finding_id);
CREATE INDEX IF NOT EXISTS idx_alerts_source   ON alerts(source_id);

CREATE TABLE IF NOT EXISTS alert_events (
    id         BIGSERIAL PRIMARY KEY,
    alert_id   BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT 'system',
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_alert_events_alert ON alert_events(alert_id);

-- ── ATT&CK Coverage ──────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS attack_coverage (
    id               BIGSERIAL PRIMARY KEY,
    rule_id          BIGINT REFERENCES attack_rules(id) ON DELETE CASCADE,
    technique_id     TEXT NOT NULL,
    sub_technique_id TEXT NOT NULL DEFAULT '',
    tactic           TEXT NOT NULL,
    att_ck_version   TEXT NOT NULL DEFAULT 'v18.1',
    coverage_state   TEXT NOT NULL DEFAULT 'rule_only',
    finding_count    INTEGER NOT NULL DEFAULT 0,
    last_seen_at     TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_attack_cov_technique ON attack_coverage(technique_id);

-- ── Audit Events (append-only) ────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS audit_events (
    id           BIGSERIAL PRIMARY KEY,
    actor        TEXT NOT NULL DEFAULT 'system',
    action       TEXT NOT NULL,
    entity_type  TEXT NOT NULL DEFAULT '',
    entity_id    BIGINT,
    before_state JSONB DEFAULT NULL,
    after_state  JSONB DEFAULT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    ip_addr      TEXT NOT NULL DEFAULT '',
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_action      ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_entity      ON audit_events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_occurred_at ON audit_events(occurred_at DESC);
"""


def _duration_ms(start: datetime | None, finish: datetime | None) -> int | None:
    if not start:
        return None
    end = finish or datetime.now(start.tzinfo)
    return max(0, int((end - start).total_seconds() * 1000))


class PostgresStore:
    def __init__(self, config: PostgresConfig | None = None) -> None:
        self.config = config or PostgresConfig.from_env()

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(self.config.dsn())

    def initialize(self) -> None:
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(SCHEMA_SQL)
                conn.commit()
            except Exception as e:
                conn.rollback()
                logging.error(f"Database initialization failed: {e}")
                raise

    # ── Duplicate check ───────────────────────────────────────────────────────

    def is_duplicate_hash(self, source_url: str, content_hash: str) -> bool:
        if not content_hash:
            return False
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM collected_documents WHERE source_url = %s AND content_hash = %s",
                    (source_url, content_hash)
                )
                row = cur.fetchone()
        return row is not None

    # ── Crawl Records ─────────────────────────────────────────────────────────

    def save_crawl_record(self, record: CrawlRecord) -> int:
        payload = asdict(record)
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO crawl_records (
                            source_id, url, final_url, status_code, content_type, observed_at, headers
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                        RETURNING id
                        """,
                        (
                            payload["source_id"],
                            payload["url"],
                            payload["final_url"],
                            payload["status_code"],
                            payload["content_type"],
                            payload["observed_at"],
                            json.dumps(payload["headers"]),
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return int(row[0])
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to save crawl record: {e}")
                raise

    # ── Documents ─────────────────────────────────────────────────────────────

    def save_document(self, document: CollectedDocument) -> int:
        payload = asdict(document)
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO collected_documents (
                            source_id, source_url, final_url, content_type, content_hash, title,
                            body_excerpt, metadata, request_analysis, observed_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                        RETURNING id
                        """,
                        (
                            payload["source_id"],
                            payload["source_url"],
                            payload["final_url"],
                            payload["content_type"],
                            payload["content_hash"],
                            payload["title"],
                            payload["body_excerpt"],
                            json.dumps(payload["metadata"]),
                            json.dumps(payload["request_analysis"]),
                            payload["observed_at"],
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return int(row[0])
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to save document: {e}")
                raise

    # ── Sources ───────────────────────────────────────────────────────────────

    def _row_to_source_record(self, row: tuple) -> SourceRecord:
        return SourceRecord(
            id=int(row[0]),
            url=row[1],
            platform_type=row[2],
            capture_method=row[3],
            tags=tuple(row[4] or []),
            description=row[5] or "",
            trusted=bool(row[6]),
            enabled=bool(row[7]),
            owner=row[8] or "",
            trust_level=row[9] or "unknown",
            retention_class=row[10] or "standard",
            schedule_cron=row[11] or "",
            priority_class=row[12] or "normal",
            concurrency_class=row[13] or "default",
            paused=bool(row[14]),
            scope_rules=dict(row[15] or {}),
            archived=bool(row[16]),
            last_run_at=row[17],
            consecutive_failures=int(row[18] or 0),
            last_error_msg=row[19] or "",
        )

    def add_source(self, source: SourceRecord) -> int:
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO seed_sources (
                            url, platform_type, capture_method, tags, description, trusted, enabled
                        )
                        VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s)
                        ON CONFLICT (url) DO UPDATE
                        SET
                            platform_type  = EXCLUDED.platform_type,
                            capture_method = EXCLUDED.capture_method,
                            tags           = EXCLUDED.tags,
                            description    = EXCLUDED.description,
                            trusted        = EXCLUDED.trusted,
                            enabled        = EXCLUDED.enabled
                        RETURNING id
                        """,
                        (
                            source.url,
                            source.platform_type,
                            source.capture_method,
                            json.dumps(list(source.tags)),
                            source.description,
                            source.trusted,
                            source.enabled,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return int(row[0])
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to add source {source.url}: {e}")
                raise

    def reconcile_trusted_sources(self, sources: list[SourceRecord]) -> dict:
        canonical_urls = {source.url for source in sources}
        upserted = 0
        disabled = 0
        for source in sources:
            self.add_source(source)
            upserted += 1
        for existing in self.list_sources():
            if (
                existing.id is not None
                and existing.trusted
                and existing.capture_method == "trusted_seed"
                and existing.url not in canonical_urls
                and existing.enabled
            ):
                self.update_source_enabled(existing.id, False)
                disabled += 1
        return {
            "upserted": upserted,
            "disabled_outdated": disabled,
            "active_trusted_urls": sorted(canonical_urls),
        }

    def list_sources(self, include_archived: bool = False) -> list[SourceRecord]:
        where = "" if include_archived else "WHERE s.archived = FALSE"
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT s.id, s.url, s.platform_type, s.capture_method, s.tags,
                           s.description, s.trusted, s.enabled, s.owner, s.trust_level,
                           s.retention_class, s.schedule_cron, s.priority_class,
                           s.concurrency_class, s.paused, s.scope_rules, s.archived,
                           sh.last_run_at, sh.consecutive_failures, sh.last_error_msg
                    FROM seed_sources s
                    LEFT JOIN source_health sh ON sh.source_id = s.id
                    {where}
                    ORDER BY s.trusted DESC, s.id ASC
                    """
                )
                rows = cur.fetchall()
        return [self._row_to_source_record(row) for row in rows]

    def list_enabled_sources(self) -> list[SourceRecord]:
        return [source for source in self.list_sources() if source.enabled and not source.paused and not source.archived]

    def update_source_enabled(self, source_id: int, enabled: bool) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE seed_sources SET enabled = %s WHERE id = %s",
                    (enabled, source_id),
                )
            conn.commit()

    def get_source(self, source_id: int) -> SourceRecord | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT s.id, s.url, s.platform_type, s.capture_method, s.tags,
                           s.description, s.trusted, s.enabled, s.owner, s.trust_level,
                           s.retention_class, s.schedule_cron, s.priority_class,
                           s.concurrency_class, s.paused, s.scope_rules, s.archived,
                           sh.last_run_at, sh.consecutive_failures, sh.last_error_msg
                    FROM seed_sources s
                    LEFT JOIN source_health sh ON sh.source_id = s.id
                    WHERE s.id = %s
                    """,
                    (source_id,),
                )
                row = cur.fetchone()
        if not row:
            return None
        return self._row_to_source_record(row)

    def update_source(self, source_id: int, **updates: Any) -> SourceRecord | None:
        allowed = {
            "url", "platform_type", "capture_method", "tags", "description", "trusted",
            "enabled", "paused", "schedule_cron", "owner", "trust_level",
            "retention_class", "priority_class", "concurrency_class", "scope_rules",
            "archived",
        }
        safe = {k: v for k, v in updates.items() if k in allowed}
        if not safe:
            return self.get_source(source_id)

        assignments = []
        values: list[Any] = []
        for key, value in safe.items():
            if key in {"tags", "scope_rules"}:
                assignments.append(f"{key} = %s::jsonb")
                values.append(json.dumps(value))
            else:
                assignments.append(f"{key} = %s")
                values.append(value)

        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        f"UPDATE seed_sources SET {', '.join(assignments)} WHERE id = %s RETURNING id",
                        values + [source_id],
                    )
                    row = cur.fetchone()
                conn.commit()
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to update source {source_id}: {e}")
                raise
        if not row:
            return None
        return self.get_source(source_id)

    def delete_source(self, source_id: int) -> dict[str, Any]:
        source = self.get_source(source_id)
        if not source:
            return {"deleted": False, "reason": "not_found"}

        dependency_counts: dict[str, int] = {}
        with self.connect() as conn:
            with conn.cursor() as cur:
                for table, key in (
                    ("crawl_records", "crawl_records"),
                    ("findings", "findings"),
                    ("collected_documents", "documents"),
                    ("crawl_jobs", "crawl_jobs"),
                    ("source_runs", "source_runs"),
                ):
                    cur.execute(f"SELECT count(*) FROM {table} WHERE source_id = %s", (source_id,))
                    dependency_counts[key] = int(cur.fetchone()[0])

        if any(dependency_counts.values()):
            archived = self.update_source(
                source_id,
                enabled=False,
                paused=True,
                archived=True,
            )
            return {
                "deleted": True,
                "mode": "archived",
                "source": asdict(archived) if archived else None,
                "dependencies": dependency_counts,
            }

        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM seed_sources WHERE id = %s", (source_id,))
                conn.commit()
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to delete source {source_id}: {e}")
                raise
        return {"deleted": True, "mode": "deleted", "dependencies": dependency_counts}

    # ── Findings ──────────────────────────────────────────────────────────────

    def save_finding(self, finding: CTIFinding) -> int:
        summary = str(finding.summary)
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO findings (
                            source_id, source_url, summary, score, priority, reasons,
                            artifacts, mappings, analysis_mode, tlp, provenance_run_id, document_id
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            finding.source_id,
                            finding.source_url,
                            summary,
                            finding.assessment.score,
                            finding.assessment.priority,
                            json.dumps(finding.assessment.reasons, default=str),
                            json.dumps(asdict(finding.artifacts), default=str),
                            json.dumps([asdict(item) for item in finding.mappings], default=str),
                            finding.analysis_mode,
                            finding.tlp,
                            finding.provenance_run_id,
                            finding.document_id,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return int(row[0])
            except Exception as e:
                conn.rollback()
                logging.error(f"Failed to save finding for {finding.source_url}: {e}")
                raise

    def get_finding(self, finding_id: int) -> CTIFinding | None:
        from mantis_cti.models import ExtractedArtifacts, TriageAssessment, AttackMapping
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, source_id, source_url, summary, score, priority, reasons, artifacts, mappings,
                           acknowledged, tlp, analysis_mode, assigned_to, suppressed, case_id
                    FROM findings
                    WHERE id = %s
                    """,
                    (finding_id,)
                )
                row = cur.fetchone()
        if not row:
            return None
        return CTIFinding(
            source_id=row[1],
            source_url=row[2],
            summary=row[3],
            assessment=TriageAssessment(score=row[4], priority=row[5], reasons=row[6]),
            artifacts=ExtractedArtifacts(**row[7]),
            mappings=[AttackMapping(**m) for m in row[8]],
        )

    def get_finding_detail(self, finding_id: int) -> dict | None:
        """Return full finding detail dict for the API detail endpoint."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, source_id, source_url, summary, score, priority, reasons, artifacts, mappings,
                           acknowledged, tlp, analysis_mode, assigned_to, suppressed, case_id,
                           provenance_run_id, document_id, evidence_quality, requires_review, created_at
                    FROM findings WHERE id = %s
                    """,
                    (finding_id,)
                )
                row = cur.fetchone()
        if not row:
            return None
        artifacts = row[7] or {}
        mappings = row[8] or []
        status = "suppressed" if row[13] else ("acknowledged" if row[9] else ("review" if row[18] else "new"))
        detail: dict[str, Any] = {
            "id": row[0], "source_id": row[1], "source_url": row[2],
            "summary": row[3], "score": row[4], "priority": row[5],
            "reasons": row[6], "artifacts": artifacts, "mappings": mappings,
            "acknowledged": row[9], "tlp": row[10], "analysis_mode": row[11],
            "assigned_to": row[12], "suppressed": row[13], "case_id": row[14],
            "provenance_run_id": row[15], "document_id": row[16],
            "evidence_quality": row[17], "requires_review": row[18],
            "created_at": row[19].isoformat() if row[19] else None,
            "status": status,
            "evidence": [], "comments": [], "attachments": [],
            "observables": [],
            "provenance": {
                "run_id": row[15],
                "document_id": row[16],
                "source_id": row[1],
                "source_url": row[2],
                "analysis_mode": row[11],
                "created_at": row[19].isoformat() if row[19] else None,
            },
            "document": None,
            "raw_text": "",
            "normalized_text": "",
            "signals": [],
        }
        # Fetch evidence
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, evidence_type, raw_text, normalized_text, confidence,
                              source_artifact_ref, created_at
                       FROM finding_evidence WHERE finding_id = %s ORDER BY id""",
                    (finding_id,)
                )
                detail["evidence"] = [
                    {
                        "id": r[0],
                        "type": r[1],
                        "raw_text": r[2],
                        "normalized_text": r[3],
                        "confidence": r[4],
                        "source_ref": r[5],
                        "created_at": r[6].isoformat() if r[6] else None,
                        "span": r[3] or r[2] or "",
                        "context": r[2] or "",
                    }
                    for r in cur.fetchall()
                ]
                cur.execute(
                    "SELECT id, author, body, created_at FROM finding_comments WHERE finding_id = %s ORDER BY id",
                    (finding_id,)
                )
                detail["comments"] = [
                    {"id": r[0], "author": r[1], "body": r[2],
                     "created_at": r[3].isoformat() if r[3] else None}
                    for r in cur.fetchall()
                ]
                cur.execute(
                    """SELECT id, attachment_type, file_path, file_size_bytes, mime_type, created_at
                       FROM attachments WHERE finding_id = %s ORDER BY id""",
                    (finding_id,)
                )
                detail["attachments"] = [
                    {"id": r[0], "type": r[1], "path": r[2], "size": r[3],
                     "mime": r[4], "created_at": r[5].isoformat() if r[5] else None}
                    for r in cur.fetchall()
                ]
                if row[16] is not None:
                    cur.execute(
                        """SELECT source_url, final_url, content_type, title, body_excerpt,
                                  metadata, request_analysis, observed_at
                           FROM collected_documents WHERE id = %s""",
                        (row[16],),
                    )
                    doc = cur.fetchone()
                    if doc:
                        detail["document"] = {
                            "source_url": doc[0],
                            "final_url": doc[1],
                            "content_type": doc[2],
                            "title": doc[3],
                            "body_excerpt": doc[4],
                            "metadata": doc[5] or {},
                            "request_analysis": doc[6] or {},
                            "observed_at": doc[7].isoformat() if doc[7] else None,
                        }
                        detail["signals"] = list((doc[6] or {}).get("signals") or [])

        for artifact_type, values in artifacts.items():
            if isinstance(values, list):
                for value in values:
                    detail["observables"].append({"type": artifact_type, "value": value})
        first_evidence = detail["evidence"][0] if detail["evidence"] else {}
        detail["raw_text"] = first_evidence.get("raw_text") or (detail["document"] or {}).get("body_excerpt", "")
        detail["normalized_text"] = first_evidence.get("normalized_text") or detail["raw_text"]
        return detail

    def list_findings(
        self,
        limit: int = 50,
        offset: int = 0,
        priority: str | None = None,
        source_id: int | None = None,
        tactic: str | None = None,
        acknowledged: bool | None = None,
        suppressed: bool | None = None,
        analysis_mode: str | None = None,
    ) -> list[dict]:
        conditions = []
        params: list = []
        if priority:
            conditions.append("priority = %s"); params.append(priority)
        if source_id is not None:
            conditions.append("source_id = %s"); params.append(source_id)
        if acknowledged is not None:
            conditions.append("acknowledged = %s"); params.append(acknowledged)
        if suppressed is not None:
            conditions.append("suppressed = %s"); params.append(suppressed)
        if analysis_mode:
            conditions.append("analysis_mode = %s"); params.append(analysis_mode)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.extend([limit, offset])
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT id, source_id, source_url, summary, score, priority,
                               acknowledged, tlp, analysis_mode, assigned_to, suppressed,
                               case_id, created_at
                        FROM findings {where}
                        ORDER BY id DESC LIMIT %s OFFSET %s""",
                    params
                )
                rows = cur.fetchall()
        return [
            {
                "id": r[0], "source_id": r[1], "source_url": r[2],
                "summary": r[3], "score": r[4], "priority": r[5],
                "acknowledged": r[6], "tlp": r[7], "analysis_mode": r[8],
                "assigned_to": r[9], "suppressed": r[10], "case_id": r[11],
                "created_at": r[12].isoformat() if r[12] else None,
                "status": "suppressed" if r[10] else ("acknowledged" if r[6] else "new"),
            }
            for r in rows
        ]

    def acknowledge_finding(self, finding_id: int) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE findings SET acknowledged = TRUE WHERE id = %s", (finding_id,))
            conn.commit()

    def suppress_finding(self, finding_id: int, suppressed: bool = True) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE findings SET suppressed = %s WHERE id = %s", (suppressed, finding_id))
            conn.commit()

    def assign_finding(self, finding_id: int, assignee: str) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE findings SET assigned_to = %s WHERE id = %s", (assignee, finding_id))
            conn.commit()

    def add_finding_comment(self, finding_id: int, author: str, body: str) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO finding_comments (finding_id, author, body) VALUES (%s, %s, %s) RETURNING id",
                    (finding_id, author, body)
                )
                row = cur.fetchone()
            conn.commit()
        return int(row[0])

    # ── Alerts ───────────────────────────────────────────────────────────────

    def upsert_alert(
        self,
        *,
        finding_id: int,
        source_id: int | None,
        title: str,
        description: str,
        severity: str,
        priority: str,
        confidence: float | None,
        dedup_key: str,
        rule_name: str = "",
    ) -> dict[str, Any]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO alerts (
                        finding_id, source_id, title, description, severity, priority,
                        confidence, status, dedup_key, rule_name
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 'open', %s, %s)
                    ON CONFLICT (dedup_key) DO UPDATE SET
                        updated_at = NOW(),
                        finding_id = EXCLUDED.finding_id,
                        source_id = EXCLUDED.source_id,
                        title = EXCLUDED.title,
                        description = EXCLUDED.description,
                        severity = EXCLUDED.severity,
                        priority = EXCLUDED.priority,
                        confidence = COALESCE(EXCLUDED.confidence, alerts.confidence)
                    RETURNING id
                    """,
                    (
                        finding_id, source_id, title, description, severity, priority,
                        confidence, dedup_key, rule_name,
                    ),
                )
                alert_id = int(cur.fetchone()[0])
            conn.commit()
        self.add_alert_event(alert_id, "created_or_updated", note=f"finding:{finding_id}")
        alert = self.get_alert(alert_id)
        return alert or {"id": alert_id}

    def add_alert_event(self, alert_id: int, event_type: str, actor: str = "system", note: str = "") -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO alert_events (alert_id, event_type, actor, note)
                       VALUES (%s, %s, %s, %s) RETURNING id""",
                    (alert_id, event_type, actor, note),
                )
                event_id = int(cur.fetchone()[0])
            conn.commit()
        return event_id

    def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        conditions = []
        params: list[Any] = []
        if status:
            conditions.append("a.status = %s")
            params.append(status)
        if severity:
            conditions.append("a.severity = %s")
            params.append(severity)
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        params.extend([limit, offset])
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT a.id, a.finding_id, a.source_id, a.title, a.description,
                           a.severity, a.priority, a.confidence, a.status, a.dedup_key,
                           a.rule_name, a.assigned_to, a.created_at, a.updated_at,
                           a.acknowledged_at, a.resolved_at, f.source_url, f.summary
                    FROM alerts a
                    LEFT JOIN findings f ON f.id = a.finding_id
                    {where}
                    ORDER BY a.created_at DESC LIMIT %s OFFSET %s
                    """,
                    params,
                )
                rows = cur.fetchall()
        return [
            {
                "id": r[0],
                "finding_id": r[1],
                "source_id": r[2],
                "title": r[3],
                "description": r[4],
                "severity": r[5],
                "priority": r[6],
                "confidence": r[7],
                "status": r[8],
                "dedup_key": r[9],
                "rule_name": r[10],
                "assigned_to": r[11],
                "created_at": r[12].isoformat() if r[12] else None,
                "updated_at": r[13].isoformat() if r[13] else None,
                "acknowledged_at": r[14].isoformat() if r[14] else None,
                "resolved_at": r[15].isoformat() if r[15] else None,
                "source_url": r[16] or "",
                "finding_summary": r[17] or "",
            }
            for r in rows
        ]

    def get_alert(self, alert_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.id, a.finding_id, a.source_id, a.title, a.description,
                           a.severity, a.priority, a.confidence, a.status, a.dedup_key,
                           a.rule_name, a.assigned_to, a.created_at, a.updated_at,
                           a.acknowledged_at, a.resolved_at, f.source_url, f.summary
                    FROM alerts a
                    LEFT JOIN findings f ON f.id = a.finding_id
                    WHERE a.id = %s
                    """,
                    (alert_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                cur.execute(
                    "SELECT id, event_type, actor, note, created_at FROM alert_events WHERE alert_id = %s ORDER BY id DESC",
                    (alert_id,),
                )
                events = [
                    {
                        "id": ev[0],
                        "event_type": ev[1],
                        "actor": ev[2],
                        "note": ev[3],
                        "created_at": ev[4].isoformat() if ev[4] else None,
                    }
                    for ev in cur.fetchall()
                ]
        return {
            "id": row[0],
            "finding_id": row[1],
            "source_id": row[2],
            "title": row[3],
            "description": row[4],
            "severity": row[5],
            "priority": row[6],
            "confidence": row[7],
            "status": row[8],
            "dedup_key": row[9],
            "rule_name": row[10],
            "assigned_to": row[11],
            "created_at": row[12].isoformat() if row[12] else None,
            "updated_at": row[13].isoformat() if row[13] else None,
            "acknowledged_at": row[14].isoformat() if row[14] else None,
            "resolved_at": row[15].isoformat() if row[15] else None,
            "source_url": row[16] or "",
            "finding_summary": row[17] or "",
            "events": events,
        }

    def update_alert_status(
        self,
        alert_id: int,
        *,
        status: str,
        actor: str = "system",
        note: str = "",
        assigned_to: str | None = None,
    ) -> dict | None:
        set_parts = ["status = %s", "updated_at = NOW()"]
        values: list[Any] = [status]
        if status == "acknowledged":
            set_parts.append("acknowledged_at = NOW()")
        if status == "resolved":
            set_parts.append("resolved_at = NOW()")
        if assigned_to is not None:
            set_parts.append("assigned_to = %s")
            values.append(assigned_to)
        values.append(alert_id)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE alerts SET {', '.join(set_parts)} WHERE id = %s RETURNING id",
                    values,
                )
                row = cur.fetchone()
            conn.commit()
        if not row:
            return None
        self.add_alert_event(alert_id, status, actor=actor, note=note)
        return self.get_alert(alert_id)

    def assign_alert(self, alert_id: int, assignee: str, actor: str = "system") -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE alerts SET assigned_to = %s, updated_at = NOW() WHERE id = %s RETURNING id",
                    (assignee, alert_id),
                )
                row = cur.fetchone()
            conn.commit()
        if not row:
            return None
        self.add_alert_event(alert_id, "assigned", actor=actor, note=assignee)
        return self.get_alert(alert_id)

    # ── IOCs ──────────────────────────────────────────────────────────────────

    def get_all_iocs(self, limit: int = 1000) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 'domain' as type, jsonb_array_elements_text(artifacts->'domains') as value,
                           id as finding_id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'domains') > 0
                    UNION ALL
                    SELECT 'ip', jsonb_array_elements_text(artifacts->'ip_addresses'),
                           id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'ip_addresses') > 0
                    UNION ALL
                    SELECT 'hash', jsonb_array_elements_text(artifacts->'hashes'),
                           id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'hashes') > 0
                    UNION ALL
                    SELECT 'cve', jsonb_array_elements_text(artifacts->'cves'),
                           id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'cves') > 0
                    UNION ALL
                    SELECT 'email', jsonb_array_elements_text(artifacts->'emails'),
                           id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'emails') > 0
                    UNION ALL
                    SELECT 'onion', jsonb_array_elements_text(artifacts->'onion_links'),
                           id, source_url, created_at FROM findings
                    WHERE jsonb_array_length(artifacts->'onion_links') > 0
                    ORDER BY created_at DESC LIMIT %s
                    """,
                    (limit,)
                )
                rows = cur.fetchall()
        return [
            {"type": r[0], "value": r[1], "finding_id": r[2],
             "source_url": r[3], "created_at": r[4].isoformat() if r[4] else None}
            for r in rows
        ]

    # ── Crawl Frontier ───────────────────────────────────────────────────────

    def enqueue_frontier_urls(
        self,
        source_id: int | None,
        urls: list[str],
        *,
        depth: int,
        discovered_from: str,
        relevance_score: float = 0.0,
    ) -> int:
        if source_id is None or not urls:
            return 0
        import hashlib
        saved = 0
        with self.connect() as conn:
            with conn.cursor() as cur:
                for url in sorted(set(urls)):
                    parsed = urlparse(url)
                    is_onion = bool(parsed.hostname and parsed.hostname.endswith(".onion"))
                    url_hash = hashlib.sha256(url.encode()).hexdigest()
                    cur.execute(
                        """INSERT INTO crawl_frontier
                           (source_id, url, url_hash, depth, is_onion, relevance_score, discovered_from, status)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending')
                           ON CONFLICT (url_hash) DO NOTHING""",
                        (source_id, url, url_hash, depth, is_onion, relevance_score, discovered_from)
                    )
                    if cur.rowcount:
                        saved += 1
            conn.commit()
        return saved

    # ── Graph Summary ────────────────────────────────────────────────────────

    def graph_summary(
        self,
        limit: int = 200,
        source_id: int | None = None,
        finding_id: int | None = None,
    ) -> dict:
        conditions = []
        params: list[Any] = []
        if source_id is not None:
            conditions.append("source_id = %s"); params.append(source_id)
        if finding_id is not None:
            conditions.append("id = %s"); params.append(finding_id)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)

        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT id, source_id, source_url, summary, score, priority,
                               artifacts, mappings, created_at
                        FROM findings {where}
                        ORDER BY id DESC LIMIT %s""",
                    params,
                )
                rows = cur.fetchall()

        nodes: dict[str, dict] = {}
        edges: dict[str, dict] = {}

        def add_node(node_id: str, label: str, node_type: str, **meta: Any) -> None:
            current = nodes.get(node_id)
            if current:
                current["weight"] = current.get("weight", 1) + 1
                current["metadata"].update({k: v for k, v in meta.items() if v not in (None, "")})
                return
            nodes[node_id] = {
                "id": node_id,
                "label": label,
                "type": node_type,
                "weight": 1,
                "metadata": {k: v for k, v in meta.items() if v not in (None, "")},
            }

        def add_edge(source: str, target: str, edge_type: str, **meta: Any) -> None:
            edge_id = f"{source}->{target}:{edge_type}"
            if edge_id in edges:
                edges[edge_id]["weight"] = edges[edge_id].get("weight", 1) + 1
                return
            edges[edge_id] = {
                "id": edge_id,
                "source": source,
                "target": target,
                "type": edge_type,
                "weight": 1,
                "metadata": {k: v for k, v in meta.items() if v not in (None, "")},
            }

        artifact_fields = {
            "domains": "domain",
            "ip_addresses": "ip",
            "hashes": "hash",
            "cves": "cve",
            "emails": "email",
            "onion_links": "onion",
            "urls": "url",
            "crypto_addresses": "crypto",
        }

        for row in rows:
            fid, sid, source_url, summary, score, priority, artifacts, mappings, created_at = row
            source_node = f"source:{sid or source_url}"
            finding_node = f"finding:{fid}"
            add_node(source_node, source_url or f"Source {sid}", "source", source_id=sid)
            add_node(
                finding_node,
                f"Finding #{fid}",
                "finding",
                finding_id=fid,
                score=score,
                priority=priority,
                summary=summary,
                created_at=created_at.isoformat() if created_at else None,
            )
            add_edge(source_node, finding_node, "produced")

            for field, node_type in artifact_fields.items():
                for value in (artifacts or {}).get(field, [])[:25]:
                    node_id = f"{node_type}:{value}"
                    add_node(node_id, value, node_type)
                    add_edge(finding_node, node_id, "contains")

            for mapping in (mappings or [])[:25]:
                technique_id = mapping.get("technique_id", "")
                if not technique_id:
                    continue
                node_id = f"attack:{technique_id}"
                add_node(
                    node_id,
                    technique_id,
                    "attack",
                    technique_name=mapping.get("technique_name", ""),
                    tactic=mapping.get("tactic", ""),
                    confidence=mapping.get("confidence", 0),
                )
                add_edge(finding_node, node_id, "maps_to")

        return {
            "nodes": list(nodes.values()),
            "edges": list(edges.values()),
            "stats": {
                "findings": len(rows),
                "nodes": len(nodes),
                "edges": len(edges),
            },
        }

    # ── Dashboard Summary ─────────────────────────────────────────────────────

    def dashboard_summary(self) -> dict:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM findings")
                findings_count = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM crawl_records")
                crawl_count = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM seed_sources WHERE enabled = TRUE AND archived = FALSE")
                enabled_sources = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM collected_documents")
                documents_count = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM url_intel")
                url_intel_count = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM cases")
                cases_count = int(cur.fetchone()[0])
                cur.execute("SELECT count(*) FROM alerts WHERE status NOT IN ('resolved', 'suppressed')")
                open_alerts = int(cur.fetchone()[0])
                cur.execute(
                    """SELECT id, source_url, priority, score, summary, acknowledged
                       FROM findings ORDER BY id DESC LIMIT 20"""
                )
                recent_findings = [
                    {"id": r[0], "source_url": r[1], "priority": r[2],
                     "score": r[3], "summary": r[4], "acknowledged": r[5]}
                    for r in cur.fetchall()
                ]
                cur.execute("SELECT count(*) FROM crawl_jobs WHERE status = 'running'")
                active_jobs = int(cur.fetchone()[0])
        return {
            "findings_count": findings_count,
            "crawl_count": crawl_count,
            "documents_count": documents_count,
            "enabled_sources": enabled_sources,
            "url_intel_count": url_intel_count,
            "cases_count": cases_count,
            "open_alerts": open_alerts,
            "active_jobs": active_jobs,
            "recent_findings": recent_findings,
        }

    # ── Crawl Jobs ────────────────────────────────────────────────────────────

    def create_crawl_job(self, source_id: int | None, mode: str, triggered_by: str = "scheduler",
                         transport_mode: str = "", priority: int = 5,
                         profile: dict | None = None) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO crawl_jobs
                       (source_id, mode, triggered_by, transport_mode, priority, status, profile)
                       VALUES (%s, %s, %s, %s, %s, 'queued', %s::jsonb) RETURNING id""",
                    (source_id, mode, triggered_by, transport_mode, priority,
                     json.dumps(profile or {}, default=str))
                )
                job_id = int(cur.fetchone()[0])
            conn.commit()
        return job_id

    def update_crawl_job(self, job_id: int, status: str,
                         error_class: str = "", error_msg: str = "",
                         result: dict | None = None) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                if status in ("succeeded", "failed", "canceled"):
                    cur.execute(
                        """UPDATE crawl_jobs SET status=%s, finished_at=NOW(),
                           error_class=%s, error_msg=%s, result=%s::jsonb WHERE id=%s""",
                        (status, error_class, error_msg, json.dumps(result or {}), job_id)
                    )
                elif status == "running":
                    cur.execute(
                        "UPDATE crawl_jobs SET status='running', started_at=NOW() WHERE id=%s",
                        (job_id,)
                    )
                else:
                    cur.execute("UPDATE crawl_jobs SET status=%s WHERE id=%s", (status, job_id))
            conn.commit()

    def update_crawl_job_result(self, job_id: int, result: dict) -> None:
        """Persist a live partial result while a crawl job is still running."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE crawl_jobs SET result=%s::jsonb WHERE id=%s",
                    (json.dumps(result or {}, default=str), job_id),
                )
            conn.commit()

    def emit_job_step(self, job_id: int, stage: str, status: str,
                      duration_ms: int | None = None, error_class: str = "",
                      error_msg: str = "", evidence_count: int = 0,
                      extra: dict | None = None) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO crawl_job_steps
                       (job_id, stage, status, duration_ms, error_class, error_msg, evidence_count, extra)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                    (job_id, stage, status, duration_ms, error_class, error_msg,
                     evidence_count, json.dumps(extra or {}))
                )
            conn.commit()

    def list_crawl_jobs(self, status: str | None = None,
                        source_id: int | None = None,
                        limit: int = 50) -> list[dict]:
        conditions = []
        params: list = []
        if status:
            conditions.append("j.status = %s"); params.append(status)
        if source_id is not None:
            conditions.append("j.source_id = %s"); params.append(source_id)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT j.id, j.source_id, s.url, j.mode, j.status, j.triggered_by,
                               j.priority, j.retry_count, j.transport_mode,
                               j.started_at, j.finished_at, j.error_class, j.error_msg,
                               j.profile, j.created_at, j.result, s.tags
                        FROM crawl_jobs j
                        LEFT JOIN seed_sources s ON j.source_id = s.id
                        {where} ORDER BY j.created_at DESC LIMIT %s""",
                    params
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "source_id": r[1], "source_url": r[2], "mode": r[3],
             "status": r[4], "triggered_by": r[5], "priority": r[6],
             "retry_count": r[7], "transport_mode": r[8],
             "started_at": r[9].isoformat() if r[9] else None,
             "finished_at": r[10].isoformat() if r[10] else None,
             "error_class": r[11], "error_msg": r[12], "profile": r[13] or {},
             "created_at": r[14].isoformat() if r[14] else None,
             "result": r[15] or {},
             "source_tags": r[16] or [],
             "duration_ms": _duration_ms(r[9], r[10]),
             "steps": self._list_job_steps(int(r[0]))}
            for r in rows
        ]

    def get_crawl_job_detail(self, job_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT j.id, j.source_id, s.url, j.mode, j.status, j.triggered_by,
                              j.priority, j.retry_count, j.transport_mode, j.started_at,
                              j.finished_at, j.error_class, j.error_msg, j.result, j.profile, j.created_at,
                              s.tags
                       FROM crawl_jobs j LEFT JOIN seed_sources s ON j.source_id = s.id
                       WHERE j.id = %s""",
                    (job_id,)
                )
                row = cur.fetchone()
        if not row:
            return None
        detail: dict[str, Any] = {
            "id": row[0], "source_id": row[1], "source_url": row[2],
            "mode": row[3], "status": row[4], "triggered_by": row[5],
            "priority": row[6], "retry_count": row[7], "transport_mode": row[8],
            "started_at": row[9].isoformat() if row[9] else None,
            "finished_at": row[10].isoformat() if row[10] else None,
            "error_class": row[11], "error_msg": row[12],
            "result": row[13], "profile": row[14] or {},
            "created_at": row[15].isoformat() if row[15] else None,
            "source_tags": row[16] or [],
            "duration_ms": _duration_ms(row[9], row[10]),
            "steps": [],
        }
        detail["steps"] = self._list_job_steps(job_id)
        detail["runs"] = self._list_source_runs_for_job(job_id)
        result = detail.get("result") or {}
        result_runs = result.get("runs") if isinstance(result, dict) else []
        crawl_ids = {
            int(run["crawl_record_id"])
            for run in (result_runs or [])
            if isinstance(run, dict) and run.get("crawl_record_id")
        }
        document_ids = {
            int(run["document_id"])
            for run in (result_runs or [])
            if isinstance(run, dict) and run.get("document_id")
        }
        finding_ids = {
            int(run["finding_id"])
            for run in (result_runs or [])
            if isinstance(run, dict) and run.get("finding_id")
        }
        if isinstance(result, dict) and result.get("finding_id"):
            finding_ids.add(int(result["finding_id"]))
        if isinstance(result, dict) and result.get("document_id"):
            document_ids.add(int(result["document_id"]))
        if isinstance(result, dict) and result.get("crawl_record_id"):
            crawl_ids.add(int(result["crawl_record_id"]))
        finding_ids.update(
            int(run["finding_id"])
            for run in detail["runs"]
            if run.get("finding_id")
        )
        document_ids.update(
            int(run["document_id"])
            for run in detail["runs"]
            if run.get("document_id")
        )
        detail["crawl_records"] = [self._get_crawl_record_summary(cid) for cid in sorted(crawl_ids)]
        detail["crawl_records"] = [item for item in detail["crawl_records"] if item]
        detail["documents"] = [self._get_document_summary(did) for did in sorted(document_ids)]
        detail["documents"] = [item for item in detail["documents"] if item]
        detail["findings"] = [self.get_finding_detail(fid) for fid in sorted(finding_ids)]
        detail["findings"] = [item for item in detail["findings"] if item]
        return detail

    def _list_job_steps(self, job_id: int) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, stage, status, duration_ms, error_class, error_msg,
                              retry_count, evidence_count, extra, recorded_at
                       FROM crawl_job_steps WHERE job_id = %s ORDER BY id""",
                    (job_id,)
                )
                return [
                    {"id": r[0], "stage": r[1], "status": r[2], "duration_ms": r[3],
                     "error_class": r[4], "error_msg": r[5], "retry_count": r[6],
                     "evidence_count": r[7], "extra": r[8],
                     "recorded_at": r[9].isoformat() if r[9] else None}
                    for r in cur.fetchall()
                ]

    def _list_source_runs_for_job(self, job_id: int) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, source_id, source_url, status, transport_mode, http_status,
                              content_type, content_hash, document_id, finding_id, error_class,
                              error_msg, duration_ms, evidence_count, profile, started_at, finished_at
                       FROM source_runs WHERE job_id = %s ORDER BY id""",
                    (job_id,)
                )
                return [
                    {
                        "id": r[0], "source_id": r[1], "source_url": r[2],
                        "status": r[3], "transport_mode": r[4], "http_status": r[5],
                        "content_type": r[6], "content_hash": r[7], "document_id": r[8],
                        "finding_id": r[9], "error_class": r[10], "error_msg": r[11],
                        "duration_ms": r[12], "evidence_count": r[13],
                        "profile": r[14] or {},
                        "started_at": r[15].isoformat() if r[15] else None,
                        "finished_at": r[16].isoformat() if r[16] else None,
                    }
                    for r in cur.fetchall()
                ]

    def _get_crawl_record_summary(self, crawl_record_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, source_id, url, final_url, status_code, content_type,
                              observed_at, headers
                       FROM crawl_records WHERE id = %s""",
                    (crawl_record_id,)
                )
                r = cur.fetchone()
        if not r:
            return None
        return {
            "id": r[0], "source_id": r[1], "url": r[2], "final_url": r[3],
            "status_code": r[4], "content_type": r[5],
            "observed_at": r[6].isoformat() if r[6] else None,
            "headers": r[7] or {},
        }

    def _get_document_summary(self, document_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, source_id, source_url, final_url, content_type,
                              content_hash, title, body_excerpt, metadata,
                              request_analysis, observed_at
                       FROM collected_documents WHERE id = %s""",
                    (document_id,)
                )
                r = cur.fetchone()
        if not r:
            return None
        return {
            "id": r[0], "source_id": r[1], "source_url": r[2],
            "final_url": r[3], "content_type": r[4], "content_hash": r[5],
            "title": r[6], "body_excerpt": r[7], "metadata": r[8] or {},
            "request_analysis": r[9] or {},
            "observed_at": r[10].isoformat() if r[10] else None,
        }

    # ── Source Runs ───────────────────────────────────────────────────────────

    def create_source_run(self, source_id: int | None, source_url: str,
                          job_id: int | None = None, transport_mode: str = "",
                          profile: dict | None = None) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO source_runs (job_id, source_id, source_url, transport_mode, status, profile)
                       VALUES (%s, %s, %s, %s, 'running', %s::jsonb) RETURNING id""",
                    (job_id, source_id, source_url, transport_mode,
                     json.dumps(profile or {}, default=str))
                )
                run_id = int(cur.fetchone()[0])
            conn.commit()
        return run_id

    def finish_source_run(self, run_id: int, status: str, http_status: int | None = None,
                          content_type: str = "", content_hash: str = "",
                          document_id: int | None = None, finding_id: int | None = None,
                          error_class: str = "", error_msg: str = "",
                          duration_ms: int | None = None, evidence_count: int = 0) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE source_runs SET status=%s, http_status=%s, content_type=%s,
                       content_hash=%s, document_id=%s, finding_id=%s, error_class=%s,
                       error_msg=%s, duration_ms=%s, evidence_count=%s, finished_at=NOW()
                       WHERE id=%s""",
                    (status, http_status, content_type, content_hash, document_id,
                     finding_id, error_class, error_msg, duration_ms, evidence_count, run_id)
                )
            conn.commit()

    # ── Source Health ─────────────────────────────────────────────────────────

    def upsert_source_health(self, source_id: int, **updates: Any) -> None:
        allowed = {
            "transport_health", "fetch_health", "parse_health", "finding_yield",
            "avg_latency_ms", "last_http_status", "last_dom_render_status",
            "tor_dependency_state", "last_successful_evidence_at", "last_run_at",
            "last_error_at", "last_error_msg", "consecutive_failures",
            "success_rate_7d", "total_runs", "total_successes",
        }
        safe = {k: v for k, v in updates.items() if k in allowed}
        if not safe:
            return
        set_clause = ", ".join(f"{k} = %s" for k in safe)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""INSERT INTO source_health (source_id) VALUES (%s)
                        ON CONFLICT (source_id) DO UPDATE SET {set_clause}, updated_at = NOW()""",
                    [source_id] + list(safe.values())
                )
            conn.commit()

    def get_source_health(self, source_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM source_health WHERE source_id = %s", (source_id,))
                row = cur.fetchone()
                if not row:
                    return None
                cols = [d[0] for d in cur.description]
        return {cols[i]: (v.isoformat() if isinstance(v, datetime) else v)
                for i, v in enumerate(row)}

    # ── Cases ─────────────────────────────────────────────────────────────────

    def create_case(self, title: str, description: str = "", severity: str = "medium",
                    owner: str = "", tlp: str = "TLP:AMBER",
                    related_finding_ids: list[int] | None = None) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO cases (title, description, severity, owner, tlp, related_finding_ids)
                       VALUES (%s, %s, %s, %s, %s, %s::jsonb) RETURNING id""",
                    (title, description, severity, owner, tlp,
                     json.dumps(related_finding_ids or []))
                )
                case_id = int(cur.fetchone()[0])
            conn.commit()
        return case_id

    def list_cases(self, status: str | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
        cond = "WHERE status = %s" if status else ""
        params: list = ([status] if status else []) + [limit, offset]
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT id, title, description, status, severity, owner, tlp,
                               related_finding_ids, created_at, updated_at
                        FROM cases {cond} ORDER BY created_at DESC LIMIT %s OFFSET %s""",
                    params
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "title": r[1], "description": r[2], "status": r[3],
             "severity": r[4], "owner": r[5], "tlp": r[6],
             "related_finding_ids": r[7],
             "created_at": r[8].isoformat() if r[8] else None,
             "updated_at": r[9].isoformat() if r[9] else None}
            for r in rows
        ]

    def get_case(self, case_id: int) -> dict | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
                row = cur.fetchone()
                if not row:
                    return None
                cols = [d[0] for d in cur.description]
                case = {cols[i]: (v.isoformat() if isinstance(v, datetime) else v)
                        for i, v in enumerate(row)}
                cur.execute(
                    "SELECT id, title, status, assignee, notes, created_at FROM case_tasks WHERE case_id = %s",
                    (case_id,)
                )
                case["tasks"] = [
                    {"id": r[0], "title": r[1], "status": r[2], "assignee": r[3],
                     "notes": r[4], "created_at": r[5].isoformat() if r[5] else None}
                    for r in cur.fetchall()
                ]
        return case

    def update_case(self, case_id: int, **updates: Any) -> None:
        allowed = {"title", "description", "status", "severity", "owner", "tlp"}
        safe = {k: v for k, v in updates.items() if k in allowed}
        if not safe:
            return
        set_clause = ", ".join(f"{k} = %s" for k in safe) + ", updated_at = NOW()"
        if "status" in safe and safe["status"] in ("resolved", "closed"):
            set_clause += ", closed_at = NOW()"
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE cases SET {set_clause} WHERE id = %s",
                    list(safe.values()) + [case_id]
                )
            conn.commit()

    def add_case_task(self, case_id: int, title: str, assignee: str = "",
                      notes: str = "") -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO case_tasks (case_id, title, assignee, notes) VALUES (%s,%s,%s,%s) RETURNING id",
                    (case_id, title, assignee, notes)
                )
                task_id = int(cur.fetchone()[0])
            conn.commit()
        return task_id

    # ── Model Registry ────────────────────────────────────────────────────────

    def upsert_model_registry(self, model_name: str, category: str, disk_path: str,
                               disk_size_bytes: int = 0,
                               estimated_ram_bytes: int = 0) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO model_registry (model_name, category, disk_path, disk_size_bytes, estimated_ram_bytes)
                       VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (model_name) DO UPDATE SET
                           disk_path = EXCLUDED.disk_path,
                           disk_size_bytes = EXCLUDED.disk_size_bytes,
                           updated_at = NOW()
                       RETURNING id""",
                    (model_name, category, disk_path, disk_size_bytes, estimated_ram_bytes)
                )
                model_id = int(cur.fetchone()[0])
            conn.commit()
        return model_id

    def update_model_flag(self, model_name: str, **flags: Any) -> None:
        allowed = {"enabled", "warmed", "active", "failed",
                   "last_inference_at", "last_failure_at", "last_failure_msg"}
        safe = {k: v for k, v in flags.items() if k in allowed}
        if not safe:
            return
        set_clause = ", ".join(f"{k} = %s" for k in safe) + ", updated_at = NOW()"
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE model_registry SET {set_clause} WHERE model_name = %s",
                    list(safe.values()) + [model_name]
                )
            conn.commit()

    def list_models(self) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, model_name, category, disk_path, disk_size_bytes,
                              estimated_ram_bytes, enabled, warmed, active, failed, owner,
                              last_inference_at, last_failure_at, last_failure_msg,
                              created_at, updated_at
                       FROM model_registry ORDER BY model_name"""
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "model_name": r[1], "category": r[2], "disk_path": r[3],
             "disk_size_bytes": r[4], "estimated_ram_bytes": r[5],
             "enabled": r[6], "warmed": r[7], "active": r[8], "failed": r[9],
             "owner": r[10],
             "last_inference_at": r[11].isoformat() if r[11] else None,
             "last_failure_at": r[12].isoformat() if r[12] else None,
             "last_failure_msg": r[13],
             "created_at": r[14].isoformat() if r[14] else None,
             "updated_at": r[15].isoformat() if r[15] else None}
            for r in rows
        ]

    # ── Connectors ────────────────────────────────────────────────────────────

    def list_connectors(self) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT id, name, connector_type, enabled, owner, last_run_at,
                              last_success_at, last_failure_at, last_failure_msg, pending_count
                       FROM connectors ORDER BY name"""
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "name": r[1], "connector_type": r[2], "enabled": r[3],
             "owner": r[4],
             "last_run_at": r[5].isoformat() if r[5] else None,
             "last_success_at": r[6].isoformat() if r[6] else None,
             "last_failure_at": r[7].isoformat() if r[7] else None,
             "last_failure_msg": r[8], "pending_count": r[9]}
            for r in rows
        ]

    def upsert_connector(self, name: str, connector_type: str, config: dict | None = None) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO connectors (name, connector_type, config)
                       VALUES (%s, %s, %s::jsonb)
                       ON CONFLICT (name) DO UPDATE SET
                           connector_type = EXCLUDED.connector_type,
                           config = EXCLUDED.config,
                           updated_at = NOW()
                       RETURNING id""",
                    (name, connector_type, json.dumps(config or {}))
                )
                cid = int(cur.fetchone()[0])
            conn.commit()
        return cid

    # ── ATT&CK Coverage ───────────────────────────────────────────────────────

    def get_attack_coverage(self) -> list[dict]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT c.id, c.rule_id, r.tactic, c.technique_id, c.sub_technique_id,
                              r.technique_name, c.coverage_state, c.finding_count, c.last_seen_at
                       FROM attack_coverage c
                       LEFT JOIN attack_rules r ON c.rule_id = r.id
                       ORDER BY c.tactic, c.technique_id"""
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "rule_id": r[1], "tactic": r[2], "technique_id": r[3],
             "sub_technique_id": r[4], "technique_name": r[5], "coverage_state": r[6],
             "finding_count": r[7],
             "last_seen_at": r[8].isoformat() if r[8] else None}
            for r in rows
        ]

    def upsert_attack_coverage(self, rule_id: int | None, technique_id: str,
                                tactic: str, sub_technique_id: str = "",
                                coverage_state: str = "rule_only") -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO attack_coverage (rule_id, technique_id, sub_technique_id, tactic, coverage_state)
                       VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT DO NOTHING""",
                    (rule_id, technique_id, sub_technique_id, tactic, coverage_state)
                )
            conn.commit()

    # ── Audit Events ──────────────────────────────────────────────────────────

    def emit_audit(self, action: str, entity_type: str = "", entity_id: int | None = None,
                   actor: str = "system", before_state: dict | None = None,
                   after_state: dict | None = None, reason: str = "") -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO audit_events (actor, action, entity_type, entity_id, before_state, after_state, reason)
                       VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)""",
                    (actor, action, entity_type, entity_id,
                     json.dumps(before_state) if before_state else None,
                     json.dumps(after_state) if after_state else None, reason)
                )
            conn.commit()

    def list_audit_events(self, entity_type: str | None = None,
                          entity_id: int | None = None,
                          limit: int = 100) -> list[dict]:
        conditions = []
        params: list = []
        if entity_type:
            conditions.append("entity_type = %s"); params.append(entity_type)
        if entity_id is not None:
            conditions.append("entity_id = %s"); params.append(entity_id)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""SELECT id, actor, action, entity_type, entity_id, reason,
                               before_state, after_state, occurred_at
                        FROM audit_events {where} ORDER BY occurred_at DESC LIMIT %s""",
                    params
                )
                rows = cur.fetchall()
        return [
            {"id": r[0], "actor": r[1], "action": r[2], "entity_type": r[3],
             "entity_id": r[4], "reason": r[5],
             "before_state": r[6], "after_state": r[7],
             "occurred_at": r[8].isoformat() if r[8] else None}
            for r in rows
        ]

    # ── Inventory Summary ─────────────────────────────────────────────────────

    def inventory_summary(self) -> dict:
        tables = [
            ("seed_sources", "sources"), ("crawl_jobs", "crawl_jobs"),
            ("source_runs", "source_runs"), ("findings", "findings"),
            ("collected_documents", "documents"), ("crawl_records", "crawl_records"),
            ("url_intel", "url_assets"), ("cases", "cases"),
            ("model_registry", "models"), ("attack_rules", "rules"),
            ("connectors", "connectors"), ("crawl_artifacts", "crawl_artifacts"),
            ("finding_evidence", "evidence_records"), ("alerts", "alerts"),
            ("alert_events", "alert_events"), ("audit_events", "audit_events"),
        ]
        counts: dict[str, int] = {}
        with self.connect() as conn:
            with conn.cursor() as cur:
                for table, key in tables:
                    try:
                        cur.execute(f"SELECT count(*) FROM {table}")
                        counts[key] = int(cur.fetchone()[0])
                    except Exception:
                        counts[key] = 0
        return counts

    # ── URL Intel Database ────────────────────────────────────────────────────

    def upsert_url_intel(self, record: UrlIntelRecord) -> int:
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO url_intel (
                            url, url_hash, domain, is_onion, platform_type,
                            reputation_score, threat_categories,
                            associated_finding_ids, associated_ips, tags, notes, asset_type
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s)
                        ON CONFLICT (url) DO UPDATE
                        SET
                            last_seen              = NOW(),
                            times_seen             = url_intel.times_seen + 1,
                            sightings_count        = url_intel.sightings_count + 1,
                            reputation_score       = GREATEST(url_intel.reputation_score, EXCLUDED.reputation_score),
                            threat_categories      = (
                                SELECT COALESCE(jsonb_agg(DISTINCT elem), '[]'::jsonb)
                                FROM jsonb_array_elements(url_intel.threat_categories || EXCLUDED.threat_categories) elem
                            ),
                            associated_finding_ids = (
                                SELECT COALESCE(jsonb_agg(DISTINCT elem), '[]'::jsonb)
                                FROM jsonb_array_elements(url_intel.associated_finding_ids || EXCLUDED.associated_finding_ids) elem
                            ),
                            associated_ips = (
                                SELECT COALESCE(jsonb_agg(DISTINCT elem), '[]'::jsonb)
                                FROM jsonb_array_elements(url_intel.associated_ips || EXCLUDED.associated_ips) elem
                            ),
                            asset_type = EXCLUDED.asset_type
                        RETURNING id
                        """,
                        (
                            record.url, record.url_hash, record.domain, record.is_onion,
                            record.platform_type, record.reputation_score,
                            json.dumps(record.threat_categories),
                            json.dumps(record.associated_finding_ids),
                            json.dumps(record.associated_ips),
                            json.dumps(record.tags), record.notes, record.asset_type,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return int(row[0])
            except Exception as exc:
                conn.rollback()
                logging.error(f"Failed to upsert url_intel for {record.url}: {exc}")
                raise

    def get_url_intel(self, url: str) -> UrlIntelRecord | None:
        import hashlib
        url_hash = hashlib.sha256(url.encode()).hexdigest()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM url_intel WHERE url_hash = %s LIMIT 1", (url_hash,))
                row = cur.fetchone()
        if not row:
            return None
        return self._row_to_url_intel(row)

    def list_url_intel(
        self,
        domain: str | None = None,
        is_onion: bool | None = None,
        min_reputation: float | None = None,
        tag: str | None = None,
        asset_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[UrlIntelRecord]:
        conditions = []
        params: list = []
        if domain:
            conditions.append("domain = %s"); params.append(domain)
        if is_onion is not None:
            conditions.append("is_onion = %s"); params.append(is_onion)
        if min_reputation is not None:
            conditions.append("reputation_score >= %s"); params.append(min_reputation)
        if tag:
            conditions.append("tags ? %s"); params.append(tag)
        if asset_type:
            conditions.append("asset_type = %s"); params.append(asset_type)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.extend([limit, offset])
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM url_intel {where} ORDER BY reputation_score DESC, last_seen DESC LIMIT %s OFFSET %s",
                    params
                )
                rows = cur.fetchall()
        return [self._row_to_url_intel(row) for row in rows]

    def delete_url_intel(self, record_id: int) -> bool:
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM url_intel WHERE id = %s RETURNING id", (record_id,))
                    deleted = cur.fetchone() is not None
                conn.commit()
                return deleted
            except Exception as exc:
                conn.rollback()
                logging.error(f"Failed to delete url_intel id={record_id}: {exc}")
                return False

    def count_url_intel(self) -> int:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM url_intel")
                return int(cur.fetchone()[0])

    @staticmethod
    def _row_to_url_intel(row: tuple) -> UrlIntelRecord:
        # Columns: id, url, url_hash, domain, is_onion, platform_type, status,
        #          reputation_score, threat_categories, associated_finding_ids,
        #          associated_ips, tags, notes, times_seen, first_seen, last_seen,
        #          embedding, created_at  [+ new columns via SELECT *]
        return UrlIntelRecord(
            id=int(row[0]),
            url=row[1],
            domain=row[3],
            is_onion=bool(row[4]),
            platform_type=row[5],
            status=row[6],
            reputation_score=float(row[7]),
            threat_categories=list(row[8] or []),
            associated_finding_ids=[int(x) for x in (row[9] or [])],
            associated_ips=list(row[10] or []),
            tags=list(row[11] or []),
            notes=row[12] or "",
            times_seen=int(row[13]),
            first_seen=row[14],
            last_seen=row[15],
            embedding=list(row[16]) if row[16] else None,
        )

    # ── Connector Runs ───────────────────────────────────────────────────────

    def upsert_connector_run(self, run: dict) -> None:
        """
        Persist one connector dispatch attempt to connector_runs.
        ``run`` keys: connector_name, finding_id, alert_id, status, duration_ms,
                      payload_bytes, error, run_at
        """
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO connector_runs
                            (connector_id, finding_id, alert_id, trigger_type, trigger_id,
                             status, duration_ms, payload_bytes, payload_size, error_msg, run_at)
                        SELECT
                            COALESCE(
                                (SELECT id FROM connectors WHERE name = %(name)s LIMIT 1),
                                -1
                            ),
                            %(finding_id)s,
                            %(alert_id)s,
                            %(trigger_type)s,
                            %(trigger_id)s,
                            %(status)s, %(duration_ms)s, %(payload_bytes)s, %(payload_bytes)s,
                            %(error)s, %(run_at)s::timestamptz
                        """,
                        {
                            "name": run.get("connector_name", "unknown"),
                            "finding_id": run.get("finding_id"),
                            "alert_id": run.get("alert_id"),
                            "trigger_type": run.get("trigger_type", "finding"),
                            "trigger_id": run.get("trigger_id") or run.get("alert_id") or run.get("finding_id"),
                            "status": run.get("status", "unknown"),
                            "duration_ms": run.get("duration_ms", 0),
                            "payload_bytes": run.get("payload_bytes", 0),
                            "error": run.get("error"),
                            "run_at": run.get("run_at"),
                        },
                    )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                logging.debug(f"[Store] connector_run persist failed: {exc}")

    def list_connector_runs(self, connector_name: str | None = None, limit: int = 50) -> list[dict]:
        """Return recent connector runs, optionally filtered by connector name."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                if connector_name:
                    cur.execute(
                        """
                        SELECT cr.id, c.name, cr.trigger_type, cr.trigger_id,
                               cr.status, cr.duration_ms, cr.payload_bytes,
                               cr.error_msg, cr.run_at
                        FROM connector_runs cr
                        LEFT JOIN connectors c ON c.id = cr.connector_id
                        WHERE c.name = %s
                        ORDER BY cr.run_at DESC LIMIT %s
                        """,
                        (connector_name, limit),
                    )
                else:
                    cur.execute(
                        """
                        SELECT cr.id, c.name, cr.trigger_type, cr.trigger_id,
                               cr.status, cr.duration_ms, cr.payload_bytes,
                               cr.error_msg, cr.run_at
                        FROM connector_runs cr
                        LEFT JOIN connectors c ON c.id = cr.connector_id
                        ORDER BY cr.run_at DESC LIMIT %s
                        """,
                        (limit,),
                    )
                rows = cur.fetchall()
        return [
            {
                "id": r[0], "connector_name": r[1], "trigger_type": r[2],
                "trigger_id": r[3], "status": r[4], "duration_ms": r[5],
                "payload_bytes": r[6], "error_msg": r[7],
                "run_at": r[8].isoformat() if r[8] else None,
            }
            for r in rows
        ]

    # ── Connector Config (recipients + settings stored in connectors.config) ──

    def get_connector_config(self, connector_name: str) -> dict:
        """
        Return the config JSONB for a named connector.
        Returns an empty dict if the connector row doesn't exist yet.
        """
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT config FROM connectors WHERE name = %s LIMIT 1",
                    (connector_name,),
                )
                row = cur.fetchone()
        return dict(row[0] or {}) if row else {}

    def upsert_connector_config(self, connector_name: str, config: dict) -> None:
        """
        Merge ``config`` into connectors.config for the named connector,
        creating the row if it doesn't exist.
        """
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO connectors (name, connector_type, config, enabled)
                        VALUES (%s, %s, %s::jsonb, TRUE)
                        ON CONFLICT (name) DO UPDATE
                          SET config     = connectors.config || EXCLUDED.config,
                              updated_at = NOW()
                        """,
                        (connector_name, connector_name, json.dumps(config)),
                    )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                logging.error(f"[Store] upsert_connector_config failed for {connector_name!r}: {exc}")
                raise

    def list_connectors(self) -> list[dict]:
        """Return all connector rows (for legacy callers that use this directly)."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, name, connector_type, config, enabled,
                           last_run_at, last_success_at, last_failure_at, last_failure_msg, pending_count
                    FROM connectors ORDER BY name
                    """
                )
                rows = cur.fetchall()
        return [
            {
                "id": r[0], "name": r[1], "connector_type": r[2],
                "config": r[3] or {}, "enabled": r[4],
                "last_run_at": r[5].isoformat() if r[5] else None,
                "last_success_at": r[6].isoformat() if r[6] else None,
                "last_failure_at": r[7].isoformat() if r[7] else None,
                "last_failure_msg": r[8] or "", "pending_count": r[9] or 0,
            }
            for r in rows
        ]
