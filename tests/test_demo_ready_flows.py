from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from fastapi import BackgroundTasks

from mantis_cti.api_server import ManualCollectRequest, create_app
from mantis_cti.models import SourceRecord
from mantis_cti.modules.output.routing import AlertRouter, BaseConnector, ConnectorRunResult
from mantis_cti.modules.utils.validators import validate_scan_target
from mantis_cti.scheduler import run_once
from mantis_cti.storage.postgres import PostgresStore


class _FakeStore:
    def __init__(self) -> None:
        self.sources = {
            1: SourceRecord(
                id=1,
                url="https://seed.example",
                platform_type="surface_web",
                capture_method="manual_seed",
                tags=("seed",),
                description="seed source",
                enabled=True,
            )
        }
        self.added_sources: list[str] = []
        self.audit_events: list[tuple[str, int | None]] = []
        self.jobs: list[dict] = []
        self.alerts = {
            1: {
                "id": 1,
                "finding_id": 42,
                "source_id": 1,
                "title": "Seed alert",
                "description": "Initial alert",
                "severity": "high",
                "priority": "high",
                "confidence": 0.9,
                "status": "open",
                "dedup_key": "seed-alert",
                "rule_name": "priority-threshold",
                "assigned_to": "",
                "created_at": "2026-05-11T00:00:00+00:00",
                "updated_at": "2026-05-11T00:00:00+00:00",
                "acknowledged_at": None,
                "resolved_at": None,
                "source_url": "https://seed.example",
                "finding_summary": "Seed finding",
                "events": [],
            }
        }
        self.next_alert_id = 2
        self.connector_runs: list[dict] = []

    def initialize(self) -> None:
        return None

    def emit_audit(self, action: str, entity_type: str = "", entity_id: int | None = None, **_kwargs) -> None:
        self.audit_events.append((action, entity_id))

    def add_source(self, source: SourceRecord) -> int:
        self.added_sources.append(source.url)
        source_id = max(self.sources) + 1
        self.sources[source_id] = SourceRecord(id=source_id, **{k: getattr(source, k) for k in source.__dataclass_fields__ if k != "id"})
        return source_id

    def get_source(self, source_id: int) -> SourceRecord | None:
        return self.sources.get(source_id)

    def update_source(self, source_id: int, **updates):
        source = self.sources.get(source_id)
        if not source:
            return None
        for key, value in updates.items():
            setattr(source, key, value)
        return source

    def update_source_enabled(self, source_id: int, enabled: bool) -> None:
        source = self.sources[source_id]
        source.enabled = enabled

    def delete_source(self, source_id: int) -> dict:
        if source_id not in self.sources:
            return {"deleted": False, "reason": "not_found"}
        self.sources[source_id].archived = True
        self.sources[source_id].enabled = False
        self.sources[source_id].paused = True
        return {"deleted": True, "mode": "archived", "dependencies": {"findings": 1}}

    def create_crawl_job(self, source_id: int | None, mode: str, triggered_by: str = "scheduler", transport_mode: str = "", profile: dict | None = None, priority: int = 5) -> int:
        job_id = len(self.jobs) + 1
        self.jobs.append({"id": job_id, "source_id": source_id, "mode": mode, "triggered_by": triggered_by, "transport_mode": transport_mode, "profile": profile or {}, "priority": priority, "status": "queued"})
        return job_id

    def update_crawl_job(self, job_id: int, status: str, **_kwargs) -> None:
        for job in self.jobs:
            if job["id"] == job_id:
                job["status"] = status

    def list_alerts(self, **_kwargs):
        return list(self.alerts.values())

    def get_alert(self, alert_id: int):
        return self.alerts.get(alert_id)

    def update_alert_status(self, alert_id: int, *, status: str, actor: str = "system", note: str = "", assigned_to: str | None = None):
        alert = self.alerts.get(alert_id)
        if not alert:
            return None
        alert["status"] = status
        if assigned_to is not None:
            alert["assigned_to"] = assigned_to
        alert["events"].insert(0, {"id": len(alert["events"]) + 1, "event_type": status, "actor": actor, "note": note, "created_at": "2026-05-11T00:00:00+00:00"})
        return alert

    def assign_alert(self, alert_id: int, assignee: str, actor: str = "system"):
        alert = self.alerts.get(alert_id)
        if not alert:
            return None
        alert["assigned_to"] = assignee
        alert["events"].insert(0, {"id": len(alert["events"]) + 1, "event_type": "assigned", "actor": actor, "note": assignee, "created_at": "2026-05-11T00:00:00+00:00"})
        return alert

    def upsert_alert(self, **kwargs):
        alert_id = self.next_alert_id
        self.next_alert_id += 1
        alert = {
            "id": alert_id,
            "finding_id": kwargs["finding_id"],
            "source_id": kwargs["source_id"],
            "title": kwargs["title"],
            "description": kwargs["description"],
            "severity": kwargs["severity"],
            "priority": kwargs["priority"],
            "confidence": kwargs["confidence"],
            "status": "open",
            "dedup_key": kwargs["dedup_key"],
            "rule_name": kwargs.get("rule_name", ""),
            "assigned_to": "",
            "created_at": "2026-05-11T00:00:00+00:00",
            "updated_at": "2026-05-11T00:00:00+00:00",
            "acknowledged_at": None,
            "resolved_at": None,
            "source_url": "https://seed.example",
            "finding_summary": kwargs["description"],
            "events": [],
        }
        self.alerts[alert_id] = alert
        return alert

    def add_alert_event(self, alert_id: int, event_type: str, actor: str = "system", note: str = ""):
        alert = self.alerts[alert_id]
        alert["events"].insert(0, {"id": len(alert["events"]) + 1, "event_type": event_type, "actor": actor, "note": note, "created_at": "2026-05-11T00:00:00+00:00"})
        return len(alert["events"])

    def upsert_connector_run(self, run: dict) -> None:
        self.connector_runs.append(run)

    def get_connector_config(self, _name: str) -> dict:
        return {}


@pytest.fixture
async def api_client(monkeypatch):
    store = _FakeStore()
    monkeypatch.setattr("mantis_cti.api_server.PostgresStore", lambda: store)
    monkeypatch.setattr("mantis_cti.api_server.run_scheduler_once", lambda *_args, **_kwargs: {"results": []})
    monkeypatch.setattr("mantis_cti.api_server.collect_source_tree", lambda *_args, **_kwargs: {"status": "ok"})
    @asynccontextmanager
    async def _noop_lifespan(_app):
        yield
    monkeypatch.setattr("mantis_cti.api_server.lifespan", _noop_lifespan)
    monkeypatch.setattr("mantis_cti.modules.mapping.attack_rules_manager.migrate_json_to_db", lambda: 0)
    monkeypatch.setattr("mantis_cti.modules.models.registry.sync_model_registry", lambda: {"registered": 0, "missing_on_disk": 0})
    monkeypatch.setattr("mantis_cti.config.get_monitoring_config", lambda: SimpleNamespace(enabled=False, interval_secs=3600))
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield app, client, store


class _DummyConnector(BaseConnector):
    name = "dummy"

    def is_configured(self) -> bool:
        return True

    def send(self, payload, finding_id: int) -> ConnectorRunResult:
        return ConnectorRunResult(self.name, "ok", 1, payload_bytes=len(str(payload).encode("utf-8")))


class _FakeCursor:
    def __init__(self, plan):
        self._plan = plan
        self._current = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, _query, _params=None):
        self._current = self._plan.pop(0)

    def fetchone(self):
        if isinstance(self._current, list):
            return self._current[0] if self._current else None
        return self._current

    def fetchall(self):
        if self._current is None:
            return []
        if isinstance(self._current, list):
            return self._current
        return [self._current]


class _FakeConnection:
    def __init__(self, plan):
        self._plan = plan

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return _FakeCursor(self._plan)


def test_validate_scan_target_guardrails() -> None:
    normalized, is_onion = validate_scan_target("https://example.com/path#frag")
    assert normalized == "https://example.com/path"
    assert is_onion is False

    with pytest.raises(ValueError, match="Local, private"):
        validate_scan_target("http://127.0.0.1/admin")

    with pytest.raises(ValueError, match="Tor transport mode"):
        validate_scan_target(
            "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/",
            allow_onion=False,
        )


def test_get_finding_detail_normalizes_response_shape() -> None:
    store = object.__new__(PostgresStore)
    plan = [
        (
            7,
            3,
            "https://seed.example/post",
            "Credential sale observed",
            9,
            "high",
            ["credential_terms", "crypto_address"],
            {"urls": ["https://seed.example/post"], "domains": ["seed.example"], "cves": ["CVE-2026-1111"]},
            [{"technique_id": "T1583", "technique_name": "Acquire Infrastructure"}],
            False,
            "TLP:AMBER",
            "heuristic",
            "analyst-1",
            False,
            0,
            88,
            15,
            "high",
            True,
            None,
        ),
        [
            (
                1,
                "summary",
                "Raw credential sale text",
                "normalized credential sale text",
                0.87,
                "deobfuscated_text",
                None,
            )
        ],
        [
            (1, "analyst-1", "Investigating this source", None),
        ],
        [],
        (
            "https://seed.example/post",
            "https://seed.example/post?ref=1",
            "text/html",
            "Credential Listing",
            "Excerpt body",
            {"lang": "en"},
            {"signals": ["credential_terms", "cve_reference"]},
            None,
        ),
    ]
    store.connect = lambda: _FakeConnection(plan)  # type: ignore[method-assign]

    detail = store.get_finding_detail(7)
    assert detail is not None
    assert detail["id"] == 7
    assert detail["status"] == "review"
    assert detail["provenance"]["run_id"] == 88
    assert detail["document"]["title"] == "Credential Listing"
    assert detail["raw_text"] == "Raw credential sale text"
    assert detail["normalized_text"] == "normalized credential sale text"
    assert detail["signals"] == ["credential_terms", "cve_reference"]
    assert {"type": "domains", "value": "seed.example"} in detail["observables"]
    assert detail["comments"][0]["body"] == "Investigating this source"
    assert detail["evidence"][0]["span"] == "normalized credential sale text"


@pytest.mark.anyio
async def test_source_update_api_updates_source(api_client) -> None:
    _app, client, store = api_client
    resp = await client.patch(
        "/api/sources/1",
        json={
            "url": "https://updated.example",
            "platform_type": "surface_web",
            "paused": True,
            "tags": ["fresh", "demo"],
        },
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["url"] == "https://updated.example"
    assert payload["paused"] is True
    assert payload["tags"] == ["fresh", "demo"]
    assert store.sources[1].paused is True


@pytest.mark.anyio
async def test_source_delete_api_archives_when_dependencies_exist(api_client) -> None:
    _app, client, store = api_client
    resp = await client.delete("/api/sources/1")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["mode"] == "archived"
    assert store.sources[1].archived is True
    assert store.sources[1].paused is True


@pytest.mark.anyio
async def test_manual_collect_non_persistent_does_not_upsert_source(api_client) -> None:
    app, _client, store = api_client
    endpoint = next(
        route.endpoint
        for route in app.router.routes
        if getattr(route, "path", "") == "/api/collect/manual" and "POST" in getattr(route, "methods", set())
    )
    payload = await endpoint(
        ManualCollectRequest(
            url="https://scan.example",
            platform_type="surface_web",
            capture_method="static_http",
            persist=False,
            profile={"max_depth": 0, "toggles": {}},
            depth=0,
        ),
        BackgroundTasks(),
    )
    assert payload["temporary"] is True
    assert payload["source_id"] is None
    assert store.added_sources == []


@pytest.mark.anyio
async def test_alert_lifecycle_api(api_client) -> None:
    _app, client, _store = api_client

    listed = await client.get("/api/alerts")
    assert listed.status_code == 200
    assert listed.json()["count"] >= 1

    assigned = await client.post("/api/alerts/1/assign", json={"assignee": "analyst-1"})
    assert assigned.status_code == 200
    assert assigned.json()["assigned_to"] == "analyst-1"

    acknowledged = await client.post("/api/alerts/1/acknowledge")
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"

    resolved = await client.post("/api/alerts/1/resolve")
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"


def test_alert_router_creates_alert_and_links_connector_runs() -> None:
    store = _FakeStore()
    router = AlertRouter(store=store)
    router._connectors = [_DummyConnector()]
    result = router.dispatch(
        {
            "source_url": "https://seed.example",
            "priority": "high",
            "score": 9,
            "summary": "High priority credential sale",
            "tlp": "TLP:AMBER",
            "analysis_mode": "heuristic",
            "artifacts": {"domains": ["seed.example"], "cves": ["CVE-2026-1111"]},
            "mappings": [{"technique_id": "T1566", "technique_name": "Phishing", "confidence": 0.9}],
        },
        99,
        source_id=1,
    )
    assert result["dispatched"] is True
    assert result["alert_id"] is not None
    assert store.connector_runs[-1]["alert_id"] == result["alert_id"]


def test_scheduler_run_once_skips_paused_sources(monkeypatch) -> None:
    processed: list[str] = []

    class Store:
        def list_enabled_sources(self):
            return [
                SourceRecord(id=1, url="https://active.example", platform_type="surface_web"),
                SourceRecord(id=2, url="https://paused.example", platform_type="surface_web", paused=True),
            ]

        def create_crawl_job(self, **_kwargs):
            return 1

        def update_crawl_job(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(
        "mantis_cti.scheduler.collect_source",
        lambda source, **_kwargs: processed.append(source.url) or {"status": "ok", "score": 1},
    )
    result = run_once(Store(), cfg=SimpleNamespace(max_concurrent_surface=3, max_concurrent_darkweb=1))
    assert processed == ["https://active.example"]
    assert result["paused"] == 1
