"""
MANTIS-CTI Shared Validators
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Canonical validation utilities used across the pipeline to ensure
only well-formed, intelligence-relevant artifacts reach the database.

All functions are pure (no I/O, no imports from mantis_cti modules)
so they can be imported anywhere without circular-import risk.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlparse, urlunparse

# ── Internal/private TLDs and labels that are never real targets ──────────────
_INTERNAL_LABELS = frozenset({
    "localhost", "local", "internal", "intranet", "corp", "home",
    "lan", "private", "test", "invalid", "localdomain",
    "broadcasthost", "ip6-localhost", "ip6-loopback",
})

# ── Asset extension denylist (mirror of extractors.py for use here) ───────────
_ASSET_EXTENSIONS = frozenset({
    ".js", ".css", ".map", ".json", ".woff", ".woff2", ".ttf", ".eot",
    ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".avif",
    ".mp4", ".mp3", ".ogg", ".webm", ".pdf", ".zip", ".gz", ".tar",
    ".min", ".bundle", ".chunk", ".hot-update",
})

_ASSET_NAME_PARTS = frozenset({
    "jquery", "bootstrap", "angular", "react", "vue", "webpack",
    "lodash", "axios", "moment", "popper", "fontawesome", "material",
    "polyfill", "require", "vendor", "runtime", "manifest",
    "chunk", "bundle", "main", "app", "index", "common", "core",
    "defer", "async", "esm", "umd", "cjs",
})

# ── Regex patterns ────────────────────────────────────────────────────────────

# Onion v2: exactly 16 base32 chars
_ONION_V2_RE = re.compile(r"^[a-z2-7]{16}\.onion$", re.IGNORECASE)

# Onion v3: exactly 56 base32 chars
_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.IGNORECASE)

# Valid hostname label: 1-63 chars, alphanumeric + hyphens, no leading/trailing hyphen
_LABEL_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")

# IANA-style TLD: 2–24 alpha chars (generous upper bound)
_TLD_RE = re.compile(r"^[a-zA-Z]{2,24}$")

# Email
_EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}$"
)

# IPv4 — used to reject hostnames that are actually IPs
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)


# ── Individual validators ──────────────────────────────────────────────────────

def is_ipv4(value: str) -> bool:
    return bool(_IPV4_RE.match(value.strip()))


def is_valid_onion_v2(host: str) -> bool:
    """Return True if host is a structurally valid Tor v2 onion address."""
    return bool(_ONION_V2_RE.match(host.strip().lower()))


def is_valid_onion_v3(host: str) -> bool:
    """Return True if host is a structurally valid Tor v3 onion address."""
    return bool(_ONION_V3_RE.match(host.strip().lower()))


def is_valid_onion(host: str) -> bool:
    """Return True if host is a valid Tor onion address (v2 or v3)."""
    h = host.strip().lower()
    return is_valid_onion_v2(h) or is_valid_onion_v3(h)


def is_valid_hostname(host: str) -> bool:
    """
    Return True if host is a plausible, non-internal, non-asset hostname.

    Rejects:
      - IP addresses
      - onion addresses (use is_valid_onion for those)
      - single-label names (localhost, admin, etc.)
      - internal/reserved labels
      - hostnames that look like asset filenames (.js, .min, etc.)
      - labels that contain known asset library names
      - total length > 253 chars
    """
    h = host.strip().lower()

    # Too long
    if len(h) > 253:
        return False

    # Reject IPs
    if is_ipv4(h):
        return False

    # Reject onions (handled separately)
    if h.endswith(".onion"):
        return False

    # Split into labels
    labels = h.rstrip(".").split(".")
    if len(labels) < 2:
        return False

    # TLD must be alphabetic
    if not _TLD_RE.match(labels[-1]):
        return False

    # Each label must be valid
    for label in labels[:-1]:
        if not _LABEL_RE.match(label):
            return False

    # Reject internal labels anywhere in the name
    if any(lbl in _INTERNAL_LABELS for lbl in labels):
        return False

    # Reject if the hostname is actually an asset filename.
    if f".{labels[-1]}" in _ASSET_EXTENSIONS:
        return False

    # Reject if the bare name (without TLD) looks like an asset
    base = labels[0] if len(labels) >= 2 else h
    for ext in _ASSET_EXTENSIONS:
        if base.endswith(ext.lstrip(".")):
            return False

    # Reject if any non-TLD label is a known asset/library name.
    if any(label in _ASSET_NAME_PARTS for label in labels[:-1]):
        return False

    # Reject if the SLD contains known asset library names
    sld = labels[-2] if len(labels) >= 2 else base
    if sld in _ASSET_NAME_PARTS:
        return False

    return True


def is_valid_domain(host: str) -> bool:
    """Alias for is_valid_hostname — explicit name for domain-context callers."""
    return is_valid_hostname(host)


def is_valid_email(addr: str) -> bool:
    """Return True if addr looks like a valid email address."""
    return bool(_EMAIL_RE.match(addr.strip()))


def is_valid_md5(value: str) -> bool:
    return len(value) == 32 and all(c in "0123456789abcdefABCDEF" for c in value)


def is_valid_sha1(value: str) -> bool:
    return len(value) == 40 and all(c in "0123456789abcdefABCDEF" for c in value)


def is_valid_sha256(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def is_valid_hash(value: str) -> bool:
    """Return True if value is a structurally valid MD5, SHA-1, or SHA-256 hash."""
    return is_valid_md5(value) or is_valid_sha1(value) or is_valid_sha256(value)


def is_valid_cve(value: str) -> bool:
    """Return True if value matches CVE-YYYY-NNNNN format."""
    return bool(re.match(r"^CVE-\d{4}-\d{4,7}$", value, re.IGNORECASE))


# ── Batch filter helpers ───────────────────────────────────────────────────────

def filter_hosts(hosts: Iterable[str]) -> list[str]:
    """
    Filter a collection of hostnames, keeping only plausible CTI-relevant ones.
    Deduplicates and sorts the result.
    """
    seen: set[str] = set()
    out: list[str] = []
    for h in hosts:
        h = h.strip().lower()
        if h and h not in seen and is_valid_hostname(h):
            seen.add(h)
            out.append(h)
    return sorted(out)


def filter_onions(onions: Iterable[str]) -> list[str]:
    """Keep only structurally valid onion hostnames (v2 or v3), deduplicated."""
    seen: set[str] = set()
    out: list[str] = []
    for o in onions:
        # Extract the hostname part if a full URL is passed
        h = o.strip().lower()
        if "://" in h:
            from urllib.parse import urlparse
            parsed = urlparse(h)
            h = parsed.hostname or h
        if h and h not in seen and is_valid_onion(h):
            seen.add(h)
            out.append(h)
    return sorted(out)


def filter_hashes(hashes: Iterable[str]) -> list[str]:
    """Keep only structurally valid hashes, deduplicated."""
    seen: set[str] = set()
    out: list[str] = []
    for h in hashes:
        h = h.strip().lower()
        if h and h not in seen and is_valid_hash(h):
            seen.add(h)
            out.append(h)
    return sorted(out)


def filter_emails(emails: Iterable[str]) -> list[str]:
    """Keep only structurally valid email addresses, deduplicated."""
    seen: set[str] = set()
    out: list[str] = []
    for e in emails:
        e = e.strip().lower()
        if e and e not in seen and is_valid_email(e):
            seen.add(e)
            out.append(e)
    return sorted(out)


def filter_cves(cves: Iterable[str]) -> list[str]:
    """Keep only structurally valid CVE IDs, deduplicated, uppercased."""
    seen: set[str] = set()
    out: list[str] = []
    for c in cves:
        c = c.strip().upper()
        if c and c not in seen and is_valid_cve(c):
            seen.add(c)
            out.append(c)
    return sorted(out)


_BLOCKED_HOSTS = frozenset({
    "localhost",
    "0.0.0.0",
    "::1",
    "169.254.169.254",  # cloud instance metadata
    "100.100.100.200",  # Alibaba metadata
})

_BLOCKED_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
))


def _is_blocked_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in network for network in _BLOCKED_NETWORKS)


def validate_scan_target(url: str, *, allow_onion: bool = False) -> tuple[str, bool]:
    """
    Validate and normalize a user-provided collection target.

    Returns ``(normalized_url, is_onion)``.
    Raises ``ValueError`` with a user-facing message when rejected.
    """
    raw = (url or "").strip()
    if not raw:
        raise ValueError("URL is required")

    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// targets are allowed")
    if not parsed.netloc:
        raise ValueError("URL must include a valid host")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL must include a valid host")

    is_onion = host.endswith(".onion")
    if is_onion:
        if not is_valid_onion(host):
            raise ValueError("Invalid onion host")
        if not allow_onion:
            raise ValueError("Onion targets require Tor transport mode")
    else:
        if host in _BLOCKED_HOSTS or _is_blocked_ip(host):
            raise ValueError("Local, private, link-local, and metadata targets are blocked")
        if is_ipv4(host):
            pass
        elif not is_valid_hostname(host):
            raise ValueError("Host must be a valid public domain or IPv4 address")

    normalized = urlunparse(parsed._replace(fragment=""))
    return normalized, is_onion
