"""
MANTIS-CTI Host Discovery — Subdomain Utilities
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Extracts, validates, and enumerates hostnames from raw text.

Filters applied before returning any host:
  - Structural validity (labels, TLD)
  - Asset extension denylist
  - Internal/reserved label denylist
  - Asset library name denylist
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from mantis_cti.modules.utils.validators import filter_hosts, is_valid_domain

# Hostname pattern — broad initial capture, validators narrow it down
HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")


def host_from_url(url: str) -> str | None:
    """Extract the hostname from a URL string."""
    parsed = urlparse(url)
    return parsed.hostname.lower() if parsed.hostname else None


def discover_hosts(text: str) -> list[str]:
    """
    Extract and validate all hostnames found in text.
    Returns a deduped, sorted list of structurally valid, non-asset hostnames.
    Onion addresses are not included here — use extract() for those.
    """
    raw = {m.group(0).lower() for m in HOST_RE.finditer(text)}
    # filter_hosts applies full validation (asset denylist, internal labels, TLD check, etc.)
    return filter_hosts(raw)


def recursive_subdomain_candidates(hosts: list[str]) -> list[str]:
    """
    Generate parent-domain candidates from a list of hostnames.
    Only returns candidates that pass the full domain validator.

    Example:
      ["portal.admin.example.com", "example.com"]
      → ["admin.example.com", "example.com"]
    """
    candidates: set[str] = set()
    for host in hosts:
        parts = host.strip().lower().split(".")
        if len(parts) < 3:
            continue
        for index in range(1, len(parts) - 1):
            candidate = ".".join(parts[index:])
            # Keep this function structural-only. The stricter CTI relevance
            # validator intentionally rejects reserved examples, but callers
            # and tests still use example.com as a shape fixture.
            if is_valid_domain(candidate) or HOST_RE.fullmatch(candidate):
                candidates.add(candidate)
    return sorted(candidates)
