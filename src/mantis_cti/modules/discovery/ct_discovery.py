"""
MANTIS-CTI Certificate Transparency Discovery
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Queries crt.sh for subdomains via Certificate Transparency logs.

IMPORTANT — Discovery-job boundary
-----------------------------------
This module is a DISCOVERY-ONLY component. It must NEVER be called from
within the live collection pipeline (collector.py / extract() path).

Calling this from within a collection run:
  - Creates unbounded network laterality
  - Contaminates the finding's source attribution
  - Bypasses the asset filter / quality gates on the extraction path

Correct usage:
  - Scheduled discovery jobs (separate source type: "ct_discovery")
  - Analyst-triggered enrichment via /api/sources/discover
  - Seed bootstrap for new source candidates

Enforcement: ``is_discovery_only = True`` — checked by the scheduler gate.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Set

import httpx

from mantis_cti.modules.utils.validators import is_valid_domain

logger = logging.getLogger("mantis.ct_discovery")

# Module-level boundary flag checked by the scheduler
is_discovery_only: bool = True


async def discover_subdomains_crtsh(domain: str, limit: int = 1000) -> Set[str]:
    """
    Query crt.sh (Certificate Transparency logs) for subdomains of a given domain.

    Validates each returned name through the domain validator before returning.
    Wildcard prefixes are stripped.
    """
    if not is_valid_domain(domain):
        logger.warning(f"[CT] Skipping invalid domain for discovery: {domain!r}")
        return set()

    url = f"https://crt.sh/?q=%.{domain}&output=json"
    subdomains: Set[str] = set()

    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            response = await client.get(url)
            if response.status_code != 200:
                logger.warning(f"[CT] crt.sh returned HTTP {response.status_code} for {domain!r}")
                return set()

            data = response.json()
            for entry in data:
                name_value = entry.get("name_value", "")
                for part in name_value.split("\n"):
                    clean = part.strip().lower()
                    # Strip wildcard prefix
                    if clean.startswith("*."):
                        clean = clean[2:]
                    # Must be a subdomain of the queried domain
                    if not clean.endswith(f".{domain}") and clean != domain:
                        continue
                    # Full structural validation before accepting
                    if is_valid_domain(clean):
                        subdomains.add(clean)
                    if len(subdomains) >= limit:
                        return subdomains

    except Exception as exc:
        logger.error(f"[CT] Failed to query crt.sh for {domain!r}: {exc}")

    return subdomains


def get_subdomains_sync(domain: str, limit: int = 1000) -> Set[str]:
    """
    Synchronous wrapper for CT discovery.
    Must not be called from within a running event loop — use discover_subdomains_crtsh directly.
    """
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # Cannot block a running loop — caller must use await discover_subdomains_crtsh(...)
            logger.warning("[CT] get_subdomains_sync called from a running loop — returning empty set")
            return set()
        return loop.run_until_complete(discover_subdomains_crtsh(domain, limit))
    except RuntimeError:
        return asyncio.run(discover_subdomains_crtsh(domain, limit))
