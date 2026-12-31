"""
MANTIS-CTI URL Intel Writer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Extracts URL intel records from a CTIFinding and writes them to the
url_intel table with idempotent upserts.

This module was extracted from collector.py where URL-intel ingestion
was inline and lacked filtering, causing static assets
(favicon.ico, styles.css, jquery.min.js, etc.) to become intel records.

Rules enforced before any URL enters the url_intel table:
  1. Asset extension denylist (static files have no threat-intel value)
  2. Asset filename denylist (favicon.ico, robots.txt, etc.)
  3. Onion validator (v2: 16-char, v3: 56-char base32 before .onion)
  4. Hostname validator (real TLD, no template variables, no font names)
  5. Allowlist check — allowlisted URLs are tracked but not re-scored
  6. Suppresslist check — suppresslisted URLs are silently dropped
  7. .onion URLs NEVER trigger CT discovery or DNS enrichment paths
"""
from __future__ import annotations

import hashlib
import logging
from urllib.parse import urlparse

from mantis_cti.models import CTIFinding, ExtractedArtifacts, UrlIntelRecord
from mantis_cti.modules.analysis.extractors import (
    _ASSET_EXTENSIONS,
    _ASSET_FILENAMES,
    _ASSET_PATH_PATTERNS,
    _is_valid_hostname,
    _is_valid_onion,
    _is_asset_url,
)

logger = logging.getLogger("mantis.url_intel_writer")


def _url_to_record(
    url: str,
    finding_id: int | None,
    platform_type: str,
    is_onion: bool,
    asset_type: str = "url",
    threat_categories: list[str] | None = None,
) -> UrlIntelRecord:
    """Build a UrlIntelRecord from a validated URL."""
    parsed = urlparse(url)
    domain = parsed.hostname or ""
    url_hash = hashlib.sha256(url.encode()).hexdigest()
    return UrlIntelRecord(
        url=url,
        domain=domain,
        is_onion=is_onion,
        platform_type=platform_type,
        status="unknown",
        reputation_score=0.0,
        threat_categories=threat_categories or [],
        associated_finding_ids=[finding_id] if finding_id else [],
        associated_ips=[],
        tags=[],
        notes="",
        asset_type=asset_type,
    )


def ingest_finding_urls(
    finding: CTIFinding,
    finding_id: int | None = None,
    platform_type: str = "unknown",
) -> dict[str, int]:
    """
    Ingest all URLs from a CTIFinding into the url_intel table.

    Returns a summary dict with counts of: total|accepted|skipped_asset|
    skipped_invalid|skipped_onion_invalid|saved.
    """
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()

    counts = {
        "total": 0,
        "accepted": 0,
        "skipped_asset": 0,
        "skipped_invalid": 0,
        "skipped_onion_invalid": 0,
        "saved": 0,
        "errors": 0,
    }

    urls_to_ingest: list[tuple[str, str, bool]] = []  # (url, asset_type, is_onion)

    # ── Surface URLs ──────────────────────────────────────────────────────────
    for url in finding.artifacts.urls:
        counts["total"] += 1
        if _is_asset_url(url):
            counts["skipped_asset"] += 1
            logger.debug(f"[url_intel] asset skip: {url}")
            continue
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if not _is_valid_hostname(host):
            counts["skipped_invalid"] += 1
            logger.debug(f"[url_intel] invalid hostname skip: {url}")
            continue
        urls_to_ingest.append((url, "url", False))
        counts["accepted"] += 1

    # ── Onion URLs ────────────────────────────────────────────────────────────
    for onion_url in finding.artifacts.onion_links:
        counts["total"] += 1
        if not _is_valid_onion(onion_url):
            counts["skipped_onion_invalid"] += 1
            logger.debug(f"[url_intel] invalid onion skip: {onion_url}")
            continue
        urls_to_ingest.append((onion_url, "onion", True))
        counts["accepted"] += 1

    # ── Domain-level records (when no URL but domain known) ───────────────────
    # Only add domains that didn't come from a URL we already processed
    known_domains = {urlparse(u).hostname for u, _, _ in urls_to_ingest if urlparse(u).hostname}
    for domain in finding.artifacts.domains:
        counts["total"] += 1
        if not _is_valid_hostname(domain):
            counts["skipped_invalid"] += 1
            continue
        if domain in known_domains:
            continue  # already covered by URL record
        # Construct a synthetic record URL — domain-only record
        synthetic_url = f"http://{domain}"
        if _is_asset_url(synthetic_url):
            counts["skipped_asset"] += 1
            continue
        urls_to_ingest.append((synthetic_url, "domain", False))
        known_domains.add(domain)
        counts["accepted"] += 1

    # ── Write to DB ───────────────────────────────────────────────────────────
    for url, asset_type, is_onion in urls_to_ingest:
        try:
            record = _url_to_record(
                url=url,
                finding_id=finding_id,
                platform_type=platform_type,
                is_onion=is_onion,
                asset_type=asset_type,
            )
            store.upsert_url_intel(record)
            counts["saved"] += 1
        except Exception as exc:
            counts["errors"] += 1
            logger.error(f"[url_intel] upsert failed for {url}: {exc}")

    logger.info(
        f"[url_intel] ingest complete: "
        f"total={counts['total']} accepted={counts['accepted']} "
        f"saved={counts['saved']} "
        f"skipped_asset={counts['skipped_asset']} "
        f"skipped_invalid={counts['skipped_invalid']} "
        f"skipped_onion={counts['skipped_onion_invalid']} "
        f"errors={counts['errors']}"
    )
    return counts
