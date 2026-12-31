import json

from mantis_cti.collector import _aggregate_tree_result, _classify_frontier_urls, select_mode_for_source
from mantis_cti.config import CollectionConfig, PostgresConfig
from mantis_cti.models import SeedSource, SourceRecord
from mantis_cti.modules.analysis.profile import AnalysisProfile
from mantis_cti.modules.analysis.metadata import extract_page_metadata
from mantis_cti.modules.analysis.request_response import analyze_crawl_record
from mantis_cti.modules.ingestion.http import FetchResult, StaticHTTPCollector
from mantis_cti.modules.ingestion.tor_diagnostics import run_tor_diagnostics
from mantis_cti.modules.ingestion.provenance import CrawlStore
from mantis_cti.modules.ingestion.providers import (
    DirectFetchProvider,
    TorDaemonFetchProvider,
    TorPythonFetchProvider,
    build_fetch_provider,
)
from mantis_cti.modules.analysis.extractors import extract
from mantis_cti.modules.discovery.subdomains import recursive_subdomain_candidates
from mantis_cti.modules.normalization.text import deobfuscate_leetspeak, normalize_unicode_text
from mantis_cti.modules.triage.scoring import score_artifacts
from mantis_cti.orchestrator import process_source
from mantis_cti.trusted_sources import TRUSTED_STARTER_SOURCES


def test_unicode_and_leetspeak_normalization() -> None:
    text = "p4ssw0rd\u200b leak"
    assert normalize_unicode_text(text) == "p4ssw0rd leak"
    assert deobfuscate_leetspeak(normalize_unicode_text(text)) == "password leak"


def test_leetspeak_preserves_structured_tokens() -> None:
    text = (
        "CVE-2024-12345 contact admin@example.com "
        "44d88612fea8a8f36de82e1278abb02f https://panel.example.com"
    )
    assert deobfuscate_leetspeak(text) == text


def test_recursive_subdomain_candidates() -> None:
    hosts = ["portal.admin.example.com", "example.com"]
    assert recursive_subdomain_candidates(hosts) == ["admin.example.com", "example.com"]


def test_extract_and_score_pipeline() -> None:
    text = (
        "Credential dump for admin.example.com at https://admin.example.com/login "
        "CVE-2024-12345 44d88612fea8a8f36de82e1278abb02f"
    )
    extracted = extract(text)
    assessment = score_artifacts(extracted, text)
    assert "admin.example.com" in extracted.domains
    assert extracted.cves == ["CVE-2024-12345"]
    assert assessment.priority == "high"


def test_orchestrator_builds_finding() -> None:
    finding = process_source(
        SeedSource(url="https://seed.example", platform_type="surface_web"),
        "Selling login combo for panel.example.com with CVE-2024-99999",
    )
    assert finding.assessment.score > 0
    assert finding.mappings


def test_static_http_collector_and_provenance_store(tmp_path) -> None:
    def fake_fetcher(url: str, headers: dict[str, str], timeout: int) -> FetchResult:
        assert headers["User-Agent"] == "MANTIS-CTI/0.1"
        assert timeout == 20
        return FetchResult(
            status_code=200,
            final_url=url,
            content_type="text/html",
            body="<html>panel.example.com</html>",
            headers={"Content-Type": "text/html"},
        )

    collector = StaticHTTPCollector(fetcher=fake_fetcher)
    artifact, record = collector.collect(
        SeedSource(url="https://seed.example", platform_type="surface_web")
    )

    assert artifact.content_type == "text/html"
    assert record.status_code == 200

    store = CrawlStore(tmp_path / "crawl.jsonl")
    store.append(record)
    lines = (tmp_path / "crawl.jsonl").read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    assert payload["status_code"] == 200


def test_postgres_config_dsn() -> None:
    cfg = PostgresConfig(
        host="localhost",
        port=5434,
        dbname="mantis_cti",
        user="postgres",
        password="secret",
    )
    dsn = cfg.dsn()
    assert "host=localhost" in dsn
    assert "port=5434" in dsn
    assert "dbname=mantis_cti" in dsn


def test_provider_factory_modes() -> None:
    assert isinstance(build_fetch_provider("direct"), DirectFetchProvider)
    assert isinstance(build_fetch_provider("tor_daemon"), TorDaemonFetchProvider)
    assert isinstance(build_fetch_provider("python_bundle"), TorPythonFetchProvider)


def test_metadata_and_request_response_analysis() -> None:
    metadata = extract_page_metadata(
        '<html><head><title>Hidden Panel</title><meta name="description" content="secret market"></head></html>',
        "text/html",
    )
    assert metadata["title"] == "Hidden Panel"
    assert metadata["description"] == "secret market"

    from mantis_cti.models import CrawlRecord

    record = CrawlRecord(
        source_id=None,
        url="https://seed.example",
        final_url="https://seed.example",
        status_code=403,
        content_type="text/html",
        headers={"Server": "nginx"},
    )
    analysis = analyze_crawl_record(record)
    assert "restricted_access" in analysis["signals"]
    assert "server_header_present" in analysis["signals"]


def test_trusted_starter_sources_present() -> None:
    urls = {source.url for source in TRUSTED_STARTER_SOURCES}
    assert "https://ahmia.fi/" in urls
    assert "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/" in urls
    assert "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/" in urls


def test_collection_mode_selection() -> None:
    cfg = CollectionConfig(surface_mode="direct", dark_web_mode="python_bundle")
    assert (
        select_mode_for_source(
            SourceRecord(id=1, url="https://ahmia.fi", platform_type="surface_web"),
            cfg,
        )
        == "direct"
    )
    assert (
        select_mode_for_source(
            SourceRecord(id=2, url="http://example.onion", platform_type="dark_web"),
            cfg,
        )
        == "python_bundle"
    )


def test_frontier_classification_skips_self_link_and_tracks_scope() -> None:
    profile = AnalysisProfile.from_value({"max_depth": 1, "scope": "same_host"})
    selected, decisions, totals = _classify_frontier_urls(
        "https://panel.example.com/root",
        None,
        profile,
        extra_urls=[
            "https://panel.example.com/root",
            "https://panel.example.com/child",
            "https://external.example.org/out",
        ],
        current_depth=0,
    )
    assert selected == ["https://panel.example.com/child"]
    assert [item["url"] for item in decisions] == [
        "https://panel.example.com/child",
        "https://external.example.org/out",
    ]
    assert totals["queued"] == 1
    assert totals["out_of_scope"] == 1


def test_tree_result_counts_in_scope_separately_from_queue_state() -> None:
    profile = AnalysisProfile.from_value({"max_depth": 1, "scope": "same_host"})
    root = SourceRecord(id=1, url="https://panel.example.com/root", platform_type="surface_web")
    runs = [
        {
            "status": "ok",
            "document_id": 1,
            "frontier_urls": ["https://panel.example.com/a"],
            "link_totals": {
                "extracted": 3,
                "queued": 1,
                "out_of_scope": 1,
                "depth_blocked": 1,
                "limit_blocked": 0,
                "duplicate": 0,
            },
            "link_decisions": [
                {"url": "https://panel.example.com/a", "status": "queued", "in_scope": True},
                {"url": "https://panel.example.com/b", "status": "depth_blocked", "in_scope": True},
                {"url": "https://external.example.org/out", "status": "out_of_scope", "in_scope": False},
            ],
            "finding": {"id": 10},
        },
        {
            "status": "ok",
            "document_id": 2,
            "frontier_urls": [],
            "link_totals": {
                "extracted": 1,
                "queued": 0,
                "out_of_scope": 0,
                "depth_blocked": 0,
                "limit_blocked": 0,
                "duplicate": 1,
            },
            "link_decisions": [
                {"url": "https://panel.example.com/a", "status": "duplicate", "in_scope": True},
            ],
            "finding": {"id": 11},
        },
    ]
    result = _aggregate_tree_result(root, "direct", profile, runs)
    totals = result["totals"]
    assert totals["child_urls_total"] == 3
    assert totals["child_urls_in_scope"] == 2
    assert totals["child_urls_out_of_scope"] == 1
    assert totals["child_urls_depth_blocked"] == 1
    assert totals["child_urls_duplicate"] == 1
    assert totals["links_extracted"] == 4


def test_tor_diagnostics_shape(monkeypatch) -> None:
    class FakeProvider:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def fetch(self, url: str, headers: dict[str, str], timeout: int) -> FetchResult:
            assert headers["User-Agent"] == "MANTIS-CTI/tor-diagnostics"
            assert timeout > 0
            return FetchResult(
                status_code=200,
                final_url=url,
                content_type="text/html",
                body="ok",
                headers={"x-mantis-transport": "tor_daemon"},
            )

    monkeypatch.setattr(
        "mantis_cti.modules.ingestion.tor_diagnostics.TorDaemonFetchProvider",
        FakeProvider,
    )
    diagnostics = run_tor_diagnostics()
    assert diagnostics["daemon_ready"] is True
    assert diagnostics["targets"]
    assert diagnostics["targets"][0]["status"] == "ok"
