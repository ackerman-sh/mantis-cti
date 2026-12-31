"""
MANTIS-CTI Artifact Extractor
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fast, synchronous, pure-regex extraction — zero network calls.

CT discovery and subdomain expansion are deliberate *discovery jobs*
run separately from the crawl pipeline. They must NEVER be called from
this function — that caused latency spikes and false positives with
asset filenames being treated as domains.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from mantis_cti.models import ExtractedArtifacts
from mantis_cti.modules.analysis.encoded import extract_encoded_strings
from mantis_cti.modules.analysis.crypto_strings import extract_crypto_strings
from mantis_cti.modules.discovery.subdomains import discover_hosts, host_from_url, recursive_subdomain_candidates

# ── Compiled Patterns ─────────────────────────────────────────────────────────

URL_RE    = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
ONION_RE  = re.compile(r"http[s]?://([a-zA-Z2-7]{16}|[a-zA-Z2-7]{56})\.onion(?:[^\s'\"<>]*)?", re.IGNORECASE)
BARE_ONION_RE = re.compile(r"\b([a-zA-Z2-7]{16}|[a-zA-Z2-7]{56})\.onion\b", re.IGNORECASE)
IP_RE     = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
EMAIL_RE  = re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", re.IGNORECASE)
CVE_RE    = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
BTC_RE    = re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b")
HASH_RE   = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")

# ── Asset Extension Denylist ──────────────────────────────────────────────────
# Any URL whose last path segment matches these patterns is a static asset,
# NOT an intelligence indicator. Enforced here before the URL enters any
# URL-intel or frontier table.

_ASSET_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map", ".ts",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".mp4", ".mp3", ".ogg", ".wav", ".webm",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".rar", ".7z",
    ".exe", ".dll", ".so", ".bin",
})

_ASSET_FILENAMES = frozenset({
    "favicon.ico", "robots.txt", "sitemap.xml",
    "torbrowser.html", "torbutton.html",
    "jquery.js", "jquery.min.js",
    "bootstrap.js", "bootstrap.min.js",
    "react.js", "react.min.js", "vue.js", "angular.js",
    "styles.css", "style.css", "main.css", "app.css",
    "manifest.json", "service-worker.js", "sw.js",
})

# Patterns that look like URL paths but are clearly not intel indicators
_ASSET_PATH_PATTERNS = re.compile(
    r"(?:"
    r"/__webpack_hmr|/hot-update\."
    r"|/_next/static/"
    r"|/assets/"
    r"|/static/"
    r"|/cdn-cgi/"
    r")",
    re.IGNORECASE,
)

# ── Hostname Validator ────────────────────────────────────────────────────────

# Known valid TLDs we care about for threat intel (not exhaustive — used in
# combination with length and format checks, not as sole filter)
_MIN_DOMAIN_PARTS = 2
_MAX_LABEL_LEN = 63
_MIN_TLD_LEN = 2

# Patterns that look like domains but are actually template variables, CSS
# classes, font names, etc.
_FAKE_HOSTNAME_RE = re.compile(
    r"""^(?:
    localhost|example\.com|example\.org|test\.invalid|
    \d+x\d+|                          # image dimension patterns e.g. 16x16
    [a-z]+-[a-z]+-[a-z]+|            # kebab like open-sans-light
    \w+\.(ttf|eot|woff2?|otf|svg)$|  # font file refs
    v\d+\.\d+\.\d+                   # semver strings
    )$""",
    re.IGNORECASE | re.VERBOSE,
)

# ── Onion Validator ────────────────────────────────────────────────────────────

_ONION_V2_RE = re.compile(r"^[a-z2-7]{16}$", re.IGNORECASE)
_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}$", re.IGNORECASE)


def _is_valid_onion(url: str) -> bool:
    """Return True only for structurally valid v2 (16-char) or v3 (56-char) .onion URLs."""
    try:
        host = urlparse(url).hostname or ""
        if not host.endswith(".onion"):
            return False
        label = host[:-6]  # strip '.onion'
        return bool(_ONION_V2_RE.match(label) or _ONION_V3_RE.match(label))
    except Exception:
        return False


def _is_asset_url(url: str) -> bool:
    """Return True if the URL points to a static asset (not an intel indicator)."""
    try:
        parsed = urlparse(url)
        path = parsed.path.lower()
        # Check asset path patterns (webpack, CDN, static dirs)
        if _ASSET_PATH_PATTERNS.search(path):
            return True
        # Check file extension of the last path segment
        last_segment = path.split("/")[-1]
        if not last_segment:
            return False
        # Known asset filenames
        if last_segment.lower() in _ASSET_FILENAMES:
            return True
        # Extension check
        dot_pos = last_segment.rfind(".")
        if dot_pos > 0:
            ext = last_segment[dot_pos:].lower()
            if ext in _ASSET_EXTENSIONS:
                return True
    except Exception:
        pass
    return False


def _is_valid_hostname(host: str) -> bool:
    """Basic structural validation — reject obvious non-hostnames."""
    if not host or len(host) > 253:
        return False
    # Localhost and reserved patterns
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return False
    # Must have at least two parts
    parts = host.split(".")
    if len(parts) < _MIN_DOMAIN_PARTS:
        return False
    # Each label must be ≤63 chars
    if any(len(p) > _MAX_LABEL_LEN or len(p) == 0 for p in parts):
        return False
    # TLD must be at least 2 chars, all-alpha
    tld = parts[-1]
    if len(tld) < _MIN_TLD_LEN or not tld.isalpha():
        return False
    # Reject fake hostnames (template vars, image dimensions, font names)
    if _FAKE_HOSTNAME_RE.match(host):
        return False
    return True


COMMON_CREDENTIAL_TERMS = ("credential", "password", "combo", "login", "dump", "leak")


def extract(text: str) -> ExtractedArtifacts:
    """
    Transform raw text into structured artifact records.

    IMPORTANT: This function is fast and pure — no network calls, no DB writes.
    CT discovery, subdomain expansion, and URL-intel ingestion are separate
    pipeline stages and must NEVER be called from here.
    """
    # ── URLs: extract and filter asset files ─────────────────────────────────
    all_urls: list[str] = []
    onion_links: list[str] = []
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:)'\"")  # strip trailing punctuation
        # Validate and separate onions from surface URLs
        if ".onion" in url.lower():
            if _is_valid_onion(url):
                onion_links.append(url)
            # Do NOT add invalid onion URLs to surface url list
        else:
            if not _is_asset_url(url):
                all_urls.append(url)

    for match in BARE_ONION_RE.finditer(text):
        host = match.group(0).lower()
        url = f"http://{host}/"
        if _is_valid_onion(url):
            onion_links.append(url)

    urls = sorted(set(all_urls))
    onion_links = sorted(set(onion_links))

    # ── Domains: discover from text + extracted URL hosts ────────────────────
    # discover_hosts does subdomain parsing from text, NOT network discovery
    discovered_domains: set[str] = set()
    for candidate in discover_hosts(text):
        if _is_valid_hostname(candidate) and not candidate.endswith(".onion"):
            discovered_domains.add(candidate)
    for url in urls:
        host = host_from_url(url)
        if host and _is_valid_hostname(host):
            discovered_domains.add(host)

    domains = sorted(discovered_domains)

    # ── IPs: validate octet ranges (already validated by regex) ────────────
    ip_addresses = sorted({m.group(0) for m in IP_RE.finditer(text)})

    # ── Credential terms ──────────────────────────────────────────────────────
    lowered = text.lower()
    credential_terms = sorted({t for t in COMMON_CREDENTIAL_TERMS if t in lowered})

    return ExtractedArtifacts(
        urls=urls,
        onion_links=onion_links,
        domains=domains,
        subdomain_candidates=recursive_subdomain_candidates(domains),
        ip_addresses=ip_addresses,
        emails=sorted({m.group(0).lower() for m in EMAIL_RE.finditer(text)}),
        crypto_addresses=sorted({m.group(0) for m in BTC_RE.finditer(text)}),
        hashes=sorted({m.group(0).lower() for m in HASH_RE.finditer(text)}),
        cves=sorted({m.group(0).upper() for m in CVE_RE.finditer(text)}),
        credential_terms=credential_terms,
        encoded_strings=extract_encoded_strings(text),
        pgp_blocks=extract_crypto_strings(text),
    )
