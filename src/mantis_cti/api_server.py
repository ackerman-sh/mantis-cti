"""
MANTIS-CTI FastAPI Application (v2)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Full production REST API with:
  - Finding detail endpoint (fixes modal that was using STIX export path)
  - Findings list with real filters (not proxied through dashboard_summary)
  - Analyst workflow: comment, assign, suppress, open-case, bulk ops
  - Crawl jobs center: list, detail with step events
  - Source health endpoint
  - Model registry: list, enable, disable, warm, unload, self-test
  - Structured SSE log stream (/api/logs/stream replaces /api/collect/stream)
  - Cases full CRUD, tasks
  - ATT&CK coverage endpoint
  - System health: DB, Tor, scheduler, models, connectors
  - Inventory counts
  - Connectors list and dry-run test
  - Admin bootstrap endpoint
  - Source history endpoint
"""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from mantis_cti.collector import collect_source_tree
from mantis_cti.models import AttackRule, SourceRecord
from mantis_cti.modules.analysis.profile import AnalysisProfile
from mantis_cti.modules.ingestion.tor_diagnostics import run_tor_diagnostics
from mantis_cti.modules.utils.validators import validate_scan_target
from mantis_cti.scheduler import run_once as run_scheduler_once
from mantis_cti.storage.postgres import PostgresStore

logger = logging.getLogger("mantis.api")

_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
_FRONTEND_SRC  = Path(__file__).resolve().parents[2] / "frontend"


# ── Pydantic request models ───────────────────────────────────────────────────

class SourceCreateRequest(BaseModel):
    url: str
    platform_type: str
    capture_method: str = "manual_seed"
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    trusted: bool = False
    enabled: bool = True

class SourceToggleRequest(BaseModel):
    enabled: bool

class SourcePauseRequest(BaseModel):
    paused: bool

class SourceUpdateRequest(BaseModel):
    url: str | None = None
    platform_type: str | None = None
    capture_method: str | None = None
    tags: list[str] | None = None
    description: str | None = None
    trusted: bool | None = None
    enabled: bool | None = None
    paused: bool | None = None
    schedule_cron: str | None = None
    owner: str | None = None
    trust_level: str | None = None
    retention_class: str | None = None
    priority_class: str | None = None
    concurrency_class: str | None = None
    scope_rules: dict[str, Any] | None = None

class CommentRequest(BaseModel):
    body: str
    author: str = "analyst"

class AssignRequest(BaseModel):
    assignee: str

class SuppressRequest(BaseModel):
    suppressed: bool = True
    reason: str = ""

class OpenCaseRequest(BaseModel):
    title: str
    severity: str = "medium"
    description: str = ""

class BulkActionRequest(BaseModel):
    finding_ids: list[int]
    action: str  # acknowledge|suppress|assign|export
    value: str = ""   # assignee name for 'assign', '' for others

class CaseCreateRequest(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    owner: str = ""
    tlp: str = "TLP:AMBER"
    related_finding_ids: list[int] = Field(default_factory=list)

class CaseUpdateRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    status: str | None = None
    severity: str | None = None
    owner: str | None = None
    tlp: str | None = None

class CaseTaskRequest(BaseModel):
    title: str
    assignee: str = ""
    notes: str = ""

class RuleCreateRequest(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str
    sub_technique_id: str = ""
    att_ck_version: str = "v18.1"
    rule_type: str = "keyword"
    keywords: list[str] = Field(default_factory=list)
    regex_pattern: str = ""
    field_scope: str = ""
    weight: float = 1.0
    test_inputs: list[str] = Field(default_factory=list)
    enabled: bool = True
    staged: bool = False
    owner: str = ""

class ModelActionRequest(BaseModel):
    pass   # empty body for action endpoints

class ManualCollectRequest(BaseModel):
    url: str
    platform_type: str = "surface_web"
    capture_method: str = "manual_seed"
    tags: list[str] = Field(default_factory=list)
    persist: bool = True
    mode: str = ""  # override transport mode (direct|tor_daemon|etc.)
    profile: dict[str, Any] = Field(default_factory=dict)
    depth: int = Field(default=0, ge=0, le=5)


class AlertAssignRequest(BaseModel):
    assignee: str


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    from mantis_cti.events import SSELogHandler
    logger.info("MANTIS-CTI API startup — initialising…")

    # Wire SSE log handler
    mantis_logger = logging.getLogger("mantis")
    sse_handler = SSELogHandler()
    sse_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    mantis_logger.addHandler(sse_handler)

    # Initialize DB (auto-create tables on startup)
    try:
        store = PostgresStore()
        store.initialize()
        logger.info("DB schema ready.")
    except Exception as exc:
        logger.warning(f"DB init warning: {exc}")

    # Migrate ATT&CK rules from JSON to DB (first run only)
    try:
        from mantis_cti.modules.mapping.attack_rules_manager import migrate_json_to_db
        n = migrate_json_to_db()
        if n:
            logger.info(f"ATT&CK rules migrated: {n} rules imported from JSON")
    except Exception as exc:
        logger.warning(f"ATT&CK rule migration warning: {exc}")

    # Sync model registry
    try:
        from mantis_cti.modules.models.registry import sync_model_registry
        counts = sync_model_registry()
        logger.info(f"Model registry: {counts.get('registered', 0)} on-disk, "
                    f"{counts.get('missing_on_disk', 0)} missing")
    except Exception as exc:
        logger.warning(f"Model registry sync warning: {exc}")

    # Start background scheduler loop
    async def _monitoring_loop():
        from mantis_cti.config import get_monitoring_config
        while True:
            cfg = get_monitoring_config()
            if cfg.enabled:
                try:
                    await asyncio.to_thread(run_scheduler_once, PostgresStore(), cfg)
                except Exception as exc:
                    logger.error(f"Background collection error: {exc}")
            await asyncio.sleep(cfg.interval_secs)

    bg_task = asyncio.create_task(_monitoring_loop())
    yield
    bg_task.cancel()
    mantis_logger.removeHandler(sse_handler)
    logger.info("MANTIS-CTI API shutdown.")


# ── App factory ───────────────────────────────────────────────────────────────

def create_app() -> FastAPI:
    app = FastAPI(
        title="MANTIS-CTI API",
        description="Production-grade Cyber Threat Intelligence Platform",
        version="2.0.0",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "PATCH", "DELETE", "PUT"],
        allow_headers=["*"],
    )

    def _db() -> PostgresStore:
        return PostgresStore()

    def _tor_component_payload(tor: dict[str, Any]) -> dict[str, Any]:
        socks_ready = bool(tor.get("socks_ready") or tor.get("tor_available"))
        daemon_ready = bool(tor.get("daemon_ready"))
        target_failures = int(tor.get("target_failures") or 0)
        if socks_ready and (daemon_ready or target_failures == 0):
            status = "healthy"
        elif socks_ready:
            status = "degraded"
        else:
            status = "unhealthy"
        reason = tor.get("degraded_reason") or ""
        return {"status": status, "reason": reason, **tor}

    def _normalize_source_input(url: str, platform_type: str, *, manual_mode: str = "") -> tuple[str, str, str]:
        normalized_platform = platform_type.strip() or "surface_web"
        normalized_url, is_onion = validate_scan_target(
            url,
            allow_onion=normalized_platform == "dark_web" or manual_mode in ("tor_daemon", "python_bundle"),
        )
        transport_mode = manual_mode.strip()
        if is_onion:
            if normalized_platform != "dark_web":
                raise HTTPException(422, "Onion URLs must use platform_type=dark_web")
            if transport_mode and transport_mode not in ("tor_daemon", "python_bundle"):
                raise HTTPException(422, "Onion URLs require a Tor transport mode")
            transport_mode = transport_mode or "tor_daemon"
        return normalized_url, normalized_platform, transport_mode

    # ── Meta ─────────────────────────────────────────────────────────────────

    @app.get("/api/health", tags=["meta"])
    async def health():
        return {"status": "ok", "service": "mantis-cti", "version": "2.0.0"}

    @app.get("/api/system/health", tags=["meta"])
    async def system_health() -> dict[str, Any]:
        """Full system health: DB, Tor, scheduler, models, connectors."""
        result: dict[str, Any] = {}

        # DB
        try:
            _db().dashboard_summary()
            result["db"] = {"status": "healthy"}
        except Exception as exc:
            result["db"] = {"status": "unhealthy", "reason": str(exc)}

        # Tor
        try:
            tor = await asyncio.to_thread(run_tor_diagnostics, None, None, False)
            result["tor"] = _tor_component_payload(tor)
        except Exception as exc:
            result["tor"] = {"status": "unknown", "reason": str(exc)}

        # Scheduler
        from mantis_cti.config import get_monitoring_config
        cfg = get_monitoring_config()
        result["scheduler"] = {"enabled": cfg.enabled, "interval_secs": cfg.interval_secs}

        # Models
        try:
            models = _db().list_models()
            result["models"] = {
                "total": len(models),
                "enabled": sum(1 for m in models if m["enabled"]),
                "warmed": sum(1 for m in models if m["warmed"]),
            }
        except Exception as exc:
            result["models"] = {"status": "unknown", "reason": str(exc)}

        # Connectors
        try:
            connectors = _db().list_connectors()
            result["connectors"] = {
                "total": len(connectors),
                "enabled": sum(1 for c in connectors if c["enabled"]),
            }
        except Exception:
            result["connectors"] = {"total": 0, "enabled": 0}

        overall = "healthy" if all(
            v.get("status", "healthy") == "healthy"
            for v in result.values() if isinstance(v, dict)
        ) else "degraded"
        return {"overall": overall, "components": result}

    # ── Dashboard ─────────────────────────────────────────────────────────────

    @app.get("/api/dashboard", tags=["dashboard"])
    async def dashboard() -> dict[str, Any]:
        try:
            return _db().dashboard_summary()
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Sources ───────────────────────────────────────────────────────────────

    @app.get("/api/sources", tags=["sources"])
    async def list_sources() -> list[dict]:
        try:
            return [asdict(s) for s in _db().list_sources()]
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/sources", tags=["sources"], status_code=201)
    async def add_source(body: SourceCreateRequest) -> dict:
        try:
            normalized_url, normalized_platform, _ = _normalize_source_input(body.url, body.platform_type)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        record = SourceRecord(
            id=None, url=normalized_url, platform_type=normalized_platform,
            capture_method=body.capture_method.strip(), tags=tuple(body.tags),
            description=body.description.strip(), trusted=body.trusted, enabled=body.enabled,
        )
        try:
            sid = _db().add_source(record)
            _db().emit_audit("source.create", "source", sid, actor="api",
                             after_state={"url": normalized_url})
            return {"id": sid, "url": normalized_url}
        except Exception as exc:
            raise HTTPException(422, str(exc))

    @app.get("/api/sources/{source_id}", tags=["sources"])
    async def get_source(source_id: int) -> dict:
        src = _db().get_source(source_id)
        if not src:
            raise HTTPException(404, f"Source {source_id} not found")
        return asdict(src)

    @app.patch("/api/sources/{source_id}/toggle", tags=["sources"])
    async def toggle_source(source_id: int, body: SourceToggleRequest) -> dict:
        try:
            _db().update_source_enabled(source_id, body.enabled)
            return {"id": source_id, "enabled": body.enabled}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.patch("/api/sources/{source_id}", tags=["sources"])
    async def update_source(source_id: int, body: SourceUpdateRequest) -> dict:
        updates = {k: v for k, v in body.model_dump().items() if v is not None}
        if "url" in updates or "platform_type" in updates:
            current = _db().get_source(source_id)
            if not current:
                raise HTTPException(404, f"Source {source_id} not found")
            try:
                normalized_url, normalized_platform, _ = _normalize_source_input(
                    updates.get("url", current.url),
                    updates.get("platform_type", current.platform_type),
                )
            except ValueError as exc:
                raise HTTPException(422, str(exc))
            updates["url"] = normalized_url
            updates["platform_type"] = normalized_platform
        try:
            updated = _db().update_source(source_id, **updates)
            if not updated:
                raise HTTPException(404, f"Source {source_id} not found")
            _db().emit_audit("source.update", "source", source_id, actor="api", after_state=updates)
            return asdict(updated)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(422, str(exc))

    @app.patch("/api/sources/{source_id}/pause", tags=["sources"])
    async def pause_source(source_id: int, body: SourcePauseRequest) -> dict:
        try:
            updated = _db().update_source(source_id, paused=body.paused)
            if not updated:
                raise HTTPException(404, f"Source {source_id} not found")
            return {"id": source_id, "paused": body.paused}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.delete("/api/sources/{source_id}", tags=["sources"])
    async def delete_source(source_id: int) -> dict:
        try:
            result = _db().delete_source(source_id)
            if not result.get("deleted") and result.get("reason") == "not_found":
                raise HTTPException(404, f"Source {source_id} not found")
            _db().emit_audit(
                "source.delete" if result.get("mode") == "deleted" else "source.archive",
                "source",
                source_id,
                actor="api",
                after_state={"mode": result.get("mode"), "dependencies": result.get("dependencies", {})},
            )
            return result
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/sources/{source_id}/health", tags=["sources"])
    async def source_health(source_id: int) -> dict:
        h = _db().get_source_health(source_id)
        if not h:
            return {"source_id": source_id, "status": "no_data"}
        return h

    @app.get("/api/sources/{source_id}/history", tags=["sources"])
    async def source_history(source_id: int, limit: int = 20) -> dict:
        jobs = _db().list_crawl_jobs(source_id=source_id, limit=limit)
        return {"source_id": source_id, "runs": jobs}

    @app.post("/api/sources/bootstrap", tags=["sources"], status_code=201)
    async def bootstrap_sources() -> dict:
        from mantis_cti.trusted_sources import TRUSTED_STARTER_SOURCES
        try:
            result = _db().reconcile_trusted_sources(TRUSTED_STARTER_SOURCES)
            return {"count": len(TRUSTED_STARTER_SOURCES), "status": "reconciled", **result}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Collection ────────────────────────────────────────────────────────────

    def _bg_collect_all(store: PostgresStore):
        try:
            run_scheduler_once(store)
        except Exception as exc:
            logger.error(f"bg_collect_all failed: {exc}")

    def _bg_collect_single(
        source: SourceRecord,
        store: PostgresStore,
        job_id: int | None,
        profile: dict | None = None,
        mode: str | None = None,
    ):
        try:
            result = collect_source_tree(
                source,
                store=store,
                job_id=job_id,
                mode=mode,
                analysis_profile=profile,
            )
            if job_id:
                status_name = "succeeded" if result.get("status") not in ("error", "blocked_by_ethics") else "failed"
                store.update_crawl_job(
                    job_id,
                    status_name,
                    error_class=result.get("error_class", ""),
                    error_msg=result.get("error_msg", ""),
                    result=result,
                )
        except Exception as exc:
            logger.error(f"bg_collect_single failed for {source.url}: {exc}")
            if job_id:
                store.update_crawl_job(job_id, "failed",
                                       error_class="UnhandledCrash", error_msg=str(exc))

    @app.post("/api/collect/enabled", tags=["collection"], status_code=202)
    async def collect_all(background_tasks: BackgroundTasks) -> dict:
        store = _db()
        background_tasks.add_task(_bg_collect_all, store)
        return {"status": "accepted", "message": "Collection triggered."}

    @app.post("/api/collect/source/{source_id}", tags=["collection"], status_code=202)
    async def collect_single(source_id: int, background_tasks: BackgroundTasks) -> dict:
        store = _db()
        src = store.get_source(source_id)
        if not src:
            raise HTTPException(404, f"Source {source_id} not found")
        profile = AnalysisProfile.default().to_dict()
        job_id = store.create_crawl_job(source_id=source_id, mode="manual",
                                         triggered_by="api", profile=profile)
        store.update_crawl_job(job_id, "running")
        background_tasks.add_task(_bg_collect_single, src, store, job_id, profile, None)
        return {"status": "accepted", "job_id": job_id,
                "message": f"Collection triggered for source {source_id}."}

    @app.post("/api/collect/manual", tags=["collection"], status_code=202)
    async def manual_collect(body: ManualCollectRequest,
                              background_tasks: BackgroundTasks) -> dict:
        """Manual collect workspace — URL on demand, optionally without persisting."""
        store = _db()
        try:
            normalized_url, normalized_platform, transport_mode = _normalize_source_input(
                body.url,
                body.platform_type,
                manual_mode=body.mode,
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc))

        sid: int | None = None
        if body.persist:
            record = SourceRecord(
                id=None, url=normalized_url, platform_type=normalized_platform,
                capture_method=body.capture_method, tags=tuple(body.tags),
                description="Manual collection run", trusted=False, enabled=True,
            )
            try:
                sid = store.add_source(record)
            except Exception as exc:
                raise HTTPException(422, f"Failed to register source: {exc}")
            src = store.get_source(sid)
        else:
            src = SourceRecord(
                id=None,
                url=normalized_url,
                platform_type=normalized_platform,
                capture_method=body.capture_method,
                tags=tuple(body.tags),
                description="Temporary manual collection run",
                trusted=False,
                enabled=False,
            )
        profile_payload = dict(body.profile or {})
        if body.depth and "max_depth" not in profile_payload:
            profile_payload["max_depth"] = body.depth
        profile = AnalysisProfile.from_value(profile_payload).to_dict()
        job_id = store.create_crawl_job(
            source_id=sid,
            mode="manual",
            triggered_by="analyst_ui",
            transport_mode=transport_mode,
            profile=profile,
        )
        store.update_crawl_job(job_id, "running")
        background_tasks.add_task(_bg_collect_single, src, store, job_id, profile, transport_mode or None)
        return {
            "status": "accepted",
            "source_id": sid,
            "job_id": job_id,
            "profile": profile,
            "temporary": not body.persist,
        }

    # ── SSE Log Stream ────────────────────────────────────────────────────────

    @app.get("/api/logs/stream", tags=["observability"])
    async def log_stream(include_history: bool = True):
        """Structured SSE event stream — replaces the old /api/collect/stream."""
        from mantis_cti.events import event_bus
        async def _gen():
            async for json_str in event_bus.subscribe(include_history=include_history):
                yield f"data: {json_str}\n\n"
        return StreamingResponse(_gen(), media_type="text/event-stream")

    # Legacy alias
    @app.get("/api/collect/stream", tags=["observability"])
    async def collect_stream_legacy(include_history: bool = True):
        from mantis_cti.events import event_bus
        async def _gen():
            async for js in event_bus.subscribe(include_history=include_history):
                yield f"data: {js}\n\n"
        return StreamingResponse(_gen(), media_type="text/event-stream")

    # ── Crawl Jobs ────────────────────────────────────────────────────────────

    @app.get("/api/jobs", tags=["jobs"])
    async def list_jobs(
        status: str | None = None,
        source_id: int | None = None,
        limit: int = 50
    ) -> dict[str, Any]:
        try:
            jobs = _db().list_crawl_jobs(status=status, source_id=source_id, limit=limit)
            return {"count": len(jobs), "jobs": jobs}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/jobs/{job_id}", tags=["jobs"])
    async def get_job(job_id: int) -> dict:
        detail = _db().get_crawl_job_detail(job_id)
        if not detail:
            raise HTTPException(404, f"Job {job_id} not found")
        return detail

    # ── Findings ──────────────────────────────────────────────────────────────

    @app.get("/api/findings", tags=["findings"])
    async def list_findings(
        limit: int = 50,
        offset: int = 0,
        priority: str | None = None,
        source_id: int | None = None,
        acknowledged: bool | None = None,
        suppressed: bool | None = None,
        analysis_mode: str | None = None,
    ) -> dict[str, Any]:
        """Direct findings query with real filters (not proxied through dashboard_summary)."""
        try:
            findings = _db().list_findings(
                limit=limit, offset=offset, priority=priority,
                source_id=source_id, acknowledged=acknowledged,
                suppressed=suppressed, analysis_mode=analysis_mode,
            )
            return {"count": len(findings), "findings": findings,
                    "limit": limit, "offset": offset}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/findings/{finding_id}", tags=["findings"])
    async def get_finding(finding_id: int) -> dict:
        """
        Full finding detail — used by the finding modal.
        FIXED: The old code called /api/export/stix to render the modal;
        this endpoint returns everything the modal needs directly.
        """
        detail = _db().get_finding_detail(finding_id)
        if not detail:
            raise HTTPException(404, f"Finding {finding_id} not found")
        return detail

    @app.post("/api/findings/{finding_id}/acknowledge", tags=["findings"])
    async def acknowledge_finding(finding_id: int) -> dict:
        try:
            _db().acknowledge_finding(finding_id)
            _db().emit_audit("finding.acknowledge", "finding", finding_id)
            return {"id": finding_id, "acknowledged": True}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/findings/{finding_id}/suppress", tags=["findings"])
    async def suppress_finding(finding_id: int, body: SuppressRequest) -> dict:
        try:
            db = _db()
            db.suppress_finding(finding_id, body.suppressed)
            db.emit_audit("finding.suppress", "finding", finding_id,
                          reason=body.reason)
            return {"id": finding_id, "suppressed": body.suppressed}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/findings/{finding_id}/assign", tags=["findings"])
    async def assign_finding(finding_id: int, body: AssignRequest) -> dict:
        try:
            db = _db()
            db.assign_finding(finding_id, body.assignee)
            db.emit_audit("finding.assign", "finding", finding_id,
                          after_state={"assignee": body.assignee})
            return {"id": finding_id, "assigned_to": body.assignee}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/findings/{finding_id}/comment", tags=["findings"])
    async def add_comment(finding_id: int, body: CommentRequest) -> dict:
        try:
            comment_id = _db().add_finding_comment(finding_id, body.author, body.body)
            return {"id": comment_id, "finding_id": finding_id, "author": body.author}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/findings/{finding_id}/open-case", tags=["findings"])
    async def open_case_from_finding(finding_id: int, body: OpenCaseRequest) -> dict:
        try:
            db = _db()
            case_id = db.create_case(
                title=body.title, description=body.description,
                severity=body.severity, related_finding_ids=[finding_id],
            )
            # Link finding to case
            with db.connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE findings SET case_id = %s WHERE id = %s",
                                (case_id, finding_id))
                conn.commit()
            db.emit_audit("finding.open_case", "finding", finding_id,
                          after_state={"case_id": case_id})
            return {"case_id": case_id, "finding_id": finding_id}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/findings/bulk", tags=["findings"])
    async def bulk_action(body: BulkActionRequest) -> dict:
        """Bulk: acknowledge|suppress|assign across multiple findings."""
        db = _db()
        results = {"success": [], "failed": []}
        for fid in body.finding_ids:
            try:
                if body.action == "acknowledge":
                    db.acknowledge_finding(fid)
                elif body.action == "suppress":
                    db.suppress_finding(fid, True)
                elif body.action == "assign":
                    db.assign_finding(fid, body.value)
                results["success"].append(fid)
                db.emit_audit(f"finding.bulk_{body.action}", "finding", fid)
            except Exception as exc:
                results["failed"].append({"id": fid, "error": str(exc)})
        return results

    # ── Alerts ───────────────────────────────────────────────────────────────

    @app.get("/api/alerts", tags=["alerts"])
    async def list_alerts(
        status: str | None = None,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        try:
            alerts = _db().list_alerts(status=status, severity=severity, limit=limit, offset=offset)
            return {"count": len(alerts), "alerts": alerts, "limit": limit, "offset": offset}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/alerts/{alert_id}", tags=["alerts"])
    async def get_alert(alert_id: int) -> dict:
        alert = _db().get_alert(alert_id)
        if not alert:
            raise HTTPException(404, f"Alert {alert_id} not found")
        return alert

    @app.post("/api/alerts/{alert_id}/acknowledge", tags=["alerts"])
    async def acknowledge_alert(alert_id: int) -> dict:
        alert = _db().update_alert_status(alert_id, status="acknowledged", actor="api")
        if not alert:
            raise HTTPException(404, f"Alert {alert_id} not found")
        return alert

    @app.post("/api/alerts/{alert_id}/resolve", tags=["alerts"])
    async def resolve_alert(alert_id: int) -> dict:
        alert = _db().update_alert_status(alert_id, status="resolved", actor="api")
        if not alert:
            raise HTTPException(404, f"Alert {alert_id} not found")
        return alert

    @app.post("/api/alerts/{alert_id}/suppress", tags=["alerts"])
    async def suppress_alert(alert_id: int) -> dict:
        alert = _db().update_alert_status(alert_id, status="suppressed", actor="api")
        if not alert:
            raise HTTPException(404, f"Alert {alert_id} not found")
        return alert

    @app.post("/api/alerts/{alert_id}/assign", tags=["alerts"])
    async def assign_alert(alert_id: int, body: AlertAssignRequest) -> dict:
        alert = _db().assign_alert(alert_id, body.assignee, actor="api")
        if not alert:
            raise HTTPException(404, f"Alert {alert_id} not found")
        return alert

    # ── IOCs ──────────────────────────────────────────────────────────────────

    @app.get("/api/iocs", tags=["iocs"])
    async def get_iocs(limit: int = 1000) -> dict:
        try:
            iocs = _db().get_all_iocs(limit=limit)
            return {"count": len(iocs), "iocs": iocs}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── URL Intel ─────────────────────────────────────────────────────────────

    @app.get("/api/url-intel", tags=["url-intel"])
    async def list_url_intel(
        domain: str | None = None,
        is_onion: bool | None = None,
        min_reputation: float | None = None,
        tag: str | None = None,
        asset_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict:
        try:
            db = _db()
            records = db.list_url_intel(
                domain=domain, is_onion=is_onion, min_reputation=min_reputation,
                tag=tag, asset_type=asset_type, limit=limit, offset=offset,
            )
            return {"total": db.count_url_intel(), "limit": limit, "offset": offset,
                    "results": [asdict(r) for r in records]}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/url-intel/lookup", tags=["url-intel"])
    async def lookup_url_intel(url: str) -> dict:
        record = _db().get_url_intel(url)
        if not record:
            raise HTTPException(404, "URL not found in intel DB")
        return asdict(record)

    @app.delete("/api/url-intel/{record_id}", tags=["url-intel"])
    async def delete_url_intel(record_id: int) -> dict:
        if not _db().delete_url_intel(record_id):
            raise HTTPException(404, f"URL intel record {record_id} not found")
        return {"deleted": True, "id": record_id}

    # ── Cases ─────────────────────────────────────────────────────────────────

    @app.get("/api/cases", tags=["cases"])
    async def list_cases(
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        try:
            cases = _db().list_cases(status=status, limit=limit, offset=offset)
            return {"count": len(cases), "cases": cases}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/cases", tags=["cases"], status_code=201)
    async def create_case(body: CaseCreateRequest) -> dict:
        try:
            db = _db()
            case_id = db.create_case(
                title=body.title, description=body.description,
                severity=body.severity, owner=body.owner, tlp=body.tlp,
                related_finding_ids=body.related_finding_ids,
            )
            db.emit_audit("case.create", "case", case_id,
                          after_state={"title": body.title})
            return {"id": case_id, "title": body.title}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/cases/{case_id}", tags=["cases"])
    async def get_case(case_id: int) -> dict:
        case = _db().get_case(case_id)
        if not case:
            raise HTTPException(404, f"Case {case_id} not found")
        return case

    @app.patch("/api/cases/{case_id}", tags=["cases"])
    async def update_case(case_id: int, body: CaseUpdateRequest) -> dict:
        db = _db()
        updates = {k: v for k, v in body.model_dump().items() if v is not None}
        try:
            db.update_case(case_id, **updates)
            db.emit_audit("case.update", "case", case_id, after_state=updates)
            return {"id": case_id, "updated": list(updates.keys())}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/cases/{case_id}/tasks", tags=["cases"], status_code=201)
    async def add_case_task(case_id: int, body: CaseTaskRequest) -> dict:
        try:
            task_id = _db().add_case_task(case_id, body.title, body.assignee, body.notes)
            return {"id": task_id, "case_id": case_id}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── ATT&CK Rules ──────────────────────────────────────────────────────────

    @app.get("/api/rules", tags=["rules"])
    async def list_rules() -> list[dict]:
        from mantis_cti.modules.mapping.attack_rules_manager import list_rules as _list
        return [asdict(r) for r in _list()]

    @app.get("/api/rules/{rule_id}", tags=["rules"])
    async def get_rule(rule_id: int) -> dict:
        from mantis_cti.modules.mapping.attack_rules_manager import get_rule as _get
        rule = _get(rule_id)
        if not rule:
            raise HTTPException(404, f"Rule {rule_id} not found")
        return asdict(rule)

    @app.post("/api/rules", tags=["rules"], status_code=201)
    async def add_rule(body: RuleCreateRequest) -> dict:
        from mantis_cti.modules.mapping.attack_rules_manager import add_rule as _add
        from mantis_cti.models import AttackRule
        try:
            rule = AttackRule(
                tactic=body.tactic, technique_id=body.technique_id,
                technique_name=body.technique_name, sub_technique_id=body.sub_technique_id,
                att_ck_version=body.att_ck_version, rule_type=body.rule_type,
                keywords=body.keywords, regex_pattern=body.regex_pattern,
                field_scope=body.field_scope, weight=body.weight,
                test_inputs=body.test_inputs, enabled=body.enabled, staged=body.staged,
                owner=body.owner,
            )
            added = _add(rule)
            _db().emit_audit("rule.create", "attack_rule", added.id,
                             after_state={"technique_id": body.technique_id})
            return asdict(added)
        except (ValueError, KeyError) as exc:
            raise HTTPException(422, str(exc))

    @app.patch("/api/rules/{rule_id}", tags=["rules"])
    async def update_rule(rule_id: int, body: dict) -> dict:
        from mantis_cti.modules.mapping.attack_rules_manager import update_rule as _upd
        updated = _upd(rule_id, body)
        if not updated:
            raise HTTPException(404, f"Rule {rule_id} not found")
        _db().emit_audit("rule.update", "attack_rule", rule_id, after_state=body)
        return asdict(updated)

    @app.delete("/api/rules/{rule_id}", tags=["rules"])
    async def delete_rule(rule_id: int) -> dict:
        from mantis_cti.modules.mapping.attack_rules_manager import delete_rule as _del
        if not _del(rule_id):
            raise HTTPException(404, f"Rule {rule_id} not found")
        _db().emit_audit("rule.delete", "attack_rule", rule_id)
        return {"deleted": True, "id": rule_id}

    @app.post("/api/rules/{rule_id}/publish", tags=["rules"])
    async def publish_rule(rule_id: int) -> dict:
        from mantis_cti.modules.mapping.attack_rules_manager import publish_staged_rule
        rule = publish_staged_rule(rule_id)
        if not rule:
            raise HTTPException(404, f"Rule {rule_id} not found")
        return asdict(rule)

    # ── ATT&CK Coverage ───────────────────────────────────────────────────────

    @app.get("/api/coverage/attack", tags=["coverage"])
    async def attack_coverage() -> dict:
        try:
            coverage = _db().get_attack_coverage()
            return {"count": len(coverage), "coverage": coverage}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Model Management ──────────────────────────────────────────────────────

    @app.get("/api/models", tags=["models"])
    async def list_models() -> dict:
        try:
            models = _db().list_models()
            return {"count": len(models), "models": models}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.get("/api/models/{model_name}", tags=["models"])
    async def get_model(model_name: str) -> dict:
        models = _db().list_models()
        m = next((x for x in models if x["model_name"] == model_name), None)
        if not m:
            raise HTTPException(404, f"Model {model_name!r} not found")
        return m

    @app.post("/api/models/{model_name}/enable", tags=["models"])
    async def enable_model(model_name: str) -> dict:
        from mantis_cti.modules.models.registry import enable_model as _enable
        result = await asyncio.to_thread(_enable, model_name)
        if not result["ok"]:
            raise HTTPException(400, result.get("reason", "Enable failed"))
        _db().emit_audit("model.enable", "model_registry", actor="api",
                         after_state={"model_name": model_name})
        return result

    @app.post("/api/models/{model_name}/disable", tags=["models"])
    async def disable_model(model_name: str) -> dict:
        from mantis_cti.modules.models.registry import disable_model as _disable
        result = await asyncio.to_thread(_disable, model_name)
        _db().emit_audit("model.disable", "model_registry", actor="api",
                         after_state={"model_name": model_name})
        return result

    @app.post("/api/models/{model_name}/warm", tags=["models"])
    async def warm_model(model_name: str) -> dict:
        from mantis_cti.modules.models.registry import warm_model as _warm
        result = await asyncio.to_thread(_warm, model_name)
        if not result["ok"]:
            raise HTTPException(400, result.get("reason", "Warm failed"))
        return result

    @app.post("/api/models/{model_name}/unload", tags=["models"])
    async def unload_model(model_name: str) -> dict:
        from mantis_cti.modules.models.registry import unload_model as _unload
        return await asyncio.to_thread(_unload, model_name)

    @app.post("/api/models/{model_name}/test", tags=["models"])
    async def test_model(model_name: str) -> dict:
        from mantis_cti.modules.models.registry import run_self_test
        return await asyncio.to_thread(run_self_test, model_name)

    # ── Connectors ────────────────────────────────────────────────────────────

    @app.get("/api/connectors", tags=["connectors"])
    async def list_connectors() -> dict:
        """List all connectors with live config status and recipients."""
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            conns = router.list_connectors()
            return {"count": len(conns), "connectors": conns}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/connectors/{connector_name}/test", tags=["connectors"])
    async def test_connector(connector_name: str) -> dict:
        """Dry-run connectivity test for a connector (no real data sent)."""
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            result = await asyncio.to_thread(router.dry_run, connector_name)
            return {"connector": connector_name, **result}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    @app.get("/api/connectors/email/recipients", tags=["connectors"])
    async def get_email_recipients() -> dict:
        """Return the current list of email alert recipients."""
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            return {"recipients": router.get_email_recipients()}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/connectors/email/recipients", tags=["connectors"])
    async def add_email_recipient(body: dict) -> dict:
        """Add an email recipient. Body: { \"email\": \"addr@example.com\" }"""
        email = (body.get("email") or "").strip().lower()
        if not email or "@" not in email:
            raise HTTPException(400, "Invalid email address")
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            current = router.get_email_recipients()
            if email in current:
                return {"recipients": current, "note": "already_exists"}
            updated = current + [email]
            router.set_email_recipients(updated)
            return {"recipients": updated, "added": email}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    @app.delete("/api/connectors/email/recipients/{email}", tags=["connectors"])
    async def remove_email_recipient(email: str) -> dict:
        """Remove an email recipient by address."""
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            current = router.get_email_recipients()
            updated = [r for r in current if r.lower() != email.lower()]
            router.set_email_recipients(updated)
            return {"recipients": updated, "removed": email}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    @app.post("/api/connectors/email/test-send", tags=["connectors"])
    async def send_test_email(body: dict) -> dict:
        """Send a test alert email to a specific address. Body: { \"to\": \"addr@example.com\" }"""
        recipient = (body.get("to") or body.get("email") or "").strip()
        if not recipient or "@" not in recipient:
            raise HTTPException(400, "Invalid email address")
        try:
            from mantis_cti.modules.output.routing import AlertRouter
            router = AlertRouter(store=_db())
            result = await asyncio.to_thread(router.send_test_email, recipient)
            return {"sent_to": recipient, **result}
        except Exception as exc:
            raise HTTPException(500, str(exc))

    # ── Inventory ─────────────────────────────────────────────────────────────

    @app.get("/api/inventory", tags=["inventory"])
    async def inventory() -> dict:
        try:
            return _db().inventory_summary()
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Graph Management ─────────────────────────────────────────────────────

    @app.get("/api/graph", tags=["graph"])
    async def graph(
        limit: int = Query(200, ge=1, le=1000),
        source_id: int | None = None,
        finding_id: int | None = None,
    ) -> dict:
        try:
            return _db().graph_summary(
                limit=limit,
                source_id=source_id,
                finding_id=finding_id,
            )
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Diagnostics ───────────────────────────────────────────────────────────

    @app.get("/api/diagnostics/tor", tags=["diagnostics"])
    async def tor_diagnostics(deep: bool = False) -> dict:
        try:
            return await asyncio.to_thread(run_tor_diagnostics, None, None, deep)
        except Exception as exc:
            return {"error": str(exc), "tor_available": False}

    @app.get("/api/diagnostics", tags=["diagnostics"])
    async def full_diagnostics() -> dict:
        """All subsystems in one call — used by the Diagnostics page."""
        subsystems: dict[str, Any] = {}

        # API
        subsystems["api"] = {"status": "healthy", "version": "2.0.0"}

        # DB
        try:
            _db().inventory_summary()
            subsystems["database"] = {"status": "healthy"}
        except Exception as exc:
            subsystems["database"] = {"status": "unhealthy", "reason": str(exc)}

        # Tor
        try:
            tor = await asyncio.to_thread(run_tor_diagnostics, None, None, False)
            subsystems["tor"] = _tor_component_payload(tor)
        except Exception as exc:
            subsystems["tor"] = {"status": "unknown", "reason": str(exc)}

        # Scheduler
        from mantis_cti.config import get_monitoring_config
        cfg = get_monitoring_config()
        subsystems["scheduler"] = {
            "status": "healthy" if cfg.enabled else "paused",
            "enabled": cfg.enabled,
            "interval_secs": cfg.interval_secs,
        }

        # Models
        try:
            models = _db().list_models()
            failed_models = sum(1 for m in models if m["failed"])
            enabled_models = sum(1 for m in models if m["enabled"])
            subsystems["model_registry"] = {
                "status": "degraded" if failed_models else ("healthy" if enabled_models or models else "idle"),
                "total": len(models),
                "enabled": enabled_models,
                "warmed": sum(1 for m in models if m["warmed"]),
                "failed": failed_models,
            }
        except Exception as exc:
            subsystems["model_registry"] = {"status": "unknown", "reason": str(exc)}

        # Storage
        try:
            counts = _db().inventory_summary()
            subsystems["storage"] = {
                "status": "healthy",
                "record_counts": counts,
            }
        except Exception as exc:
            subsystems["storage"] = {"status": "unknown", "reason": str(exc)}

        overall = "healthy" if all(
            v.get("status") in ("healthy", "paused", "idle")
            for v in subsystems.values()
        ) else "degraded"
        return {"overall": overall, "subsystems": subsystems}

    # ── Analysis Config ───────────────────────────────────────────────────────

    @app.get("/api/config/analysis", tags=["config"])
    async def get_analysis_config():
        from mantis_cti.config import get_analysis_config
        return get_analysis_config().to_dict()

    @app.patch("/api/config/analysis", tags=["config"])
    async def patch_analysis_config(body: dict) -> dict:
        from mantis_cti.config import get_analysis_config
        cfg = get_analysis_config()
        cfg.update(**body)
        return cfg.to_dict()

    @app.get("/api/config/monitoring", tags=["config"])
    async def get_monitoring_config():
        from mantis_cti.config import get_monitoring_config
        return get_monitoring_config().to_dict()

    @app.patch("/api/config/monitoring", tags=["config"])
    async def patch_monitoring_config(body: dict) -> dict:
        from mantis_cti.config import get_monitoring_config
        cfg = get_monitoring_config()
        cfg.update(**body)
        return cfg.to_dict()

    # ── Admin Bootstrap ───────────────────────────────────────────────────────

    @app.get("/api/admin/bootstrap", tags=["admin"])
    async def bootstrap_status() -> dict:
        try:
            counts = _db().inventory_summary()
            return {
                "sources": counts.get("sources", 0),
                "rules": counts.get("rules", 0),
                "models": counts.get("models", 0),
                "bootstrapped": counts.get("sources", 0) > 0,
            }
        except Exception as exc:
            raise HTTPException(503, str(exc))

    @app.post("/api/admin/bootstrap", tags=["admin"], status_code=201)
    async def run_bootstrap() -> dict:
        """Seed trusted sources, migrate rules, sync model registry."""
        results: dict[str, Any] = {}
        # Sources
        try:
            from mantis_cti.trusted_sources import TRUSTED_STARTER_SOURCES
            result = _db().reconcile_trusted_sources(TRUSTED_STARTER_SOURCES)
            results["sources"] = result
        except Exception as exc:
            results["sources"] = {"error": str(exc)}
        # Rules
        try:
            from mantis_cti.modules.mapping.attack_rules_manager import migrate_json_to_db
            results["rules"] = {"migrated": migrate_json_to_db()}
        except Exception as exc:
            results["rules"] = {"error": str(exc)}
        # Models
        try:
            from mantis_cti.modules.models.registry import sync_model_registry
            results["models"] = sync_model_registry()
        except Exception as exc:
            results["models"] = {"error": str(exc)}
        return {"status": "bootstrap_complete", **results}

    # ── Export ────────────────────────────────────────────────────────────────

    @app.get("/api/export/stix", tags=["export"])
    async def export_stix(finding_ids: str) -> dict:
        try:
            from mantis_cti.modules.output.stix_taxii import build_bundle
            ids = [int(i.strip()) for i in finding_ids.split(",") if i.strip().isdigit()]
            if not ids:
                raise HTTPException(400, "No valid finding_ids provided")
            store = _db()
            findings = [f for fid in ids if (f := store.get_finding(fid)) is not None]
            if not findings:
                raise HTTPException(404, "No findings found for provided IDs")
            bundle = build_bundle(findings)
            return json.loads(bundle.serialize())
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Audit ─────────────────────────────────────────────────────────────────

    @app.get("/api/audit", tags=["audit"])
    async def list_audit(
        entity_type: str | None = None,
        entity_id: int | None = None,
        limit: int = 100,
    ) -> dict:
        try:
            events = _db().list_audit_events(entity_type=entity_type,
                                              entity_id=entity_id, limit=limit)
            return {"count": len(events), "events": events}
        except Exception as exc:
            raise HTTPException(503, str(exc))

    # ── Static frontend ───────────────────────────────────────────────────────
    # Serve Vite dist build if available, fall back to raw frontend dir
    frontend_dir = _FRONTEND_DIST if _FRONTEND_DIST.exists() else (
        _FRONTEND_SRC if _FRONTEND_SRC.exists() else None
    )
    if frontend_dir:
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")

    return app


app = create_app()


def main() -> None:
    import uvicorn
    uvicorn.run(
        "mantis_cti.api_server:app",
        host="0.0.0.0",
        port=8787,
        reload=False,
        log_level="info",
        access_log=True,
    )


if __name__ == "__main__":
    main()
