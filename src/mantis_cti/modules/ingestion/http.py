"""
MANTIS-CTI SmartHTTPCollector
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Replaces the legacy StaticHTTPCollector with a fully hardened
evasion-aware HTTP fetcher. Features:
  - fake_useragent rotation per request (with graceful fallback)
  - Realistic browser-like headers (Accept, Accept-Language, Sec-Fetch-*)
  - Configurable jitter delay from CollectionConfig
  - Tenacity exponential-backoff retries (3 attempts)
  - Preserves the same (RawArtifact, CrawlRecord) return contract
  - Supports provider injection (Tor or direct)
"""
from __future__ import annotations

import logging
import random
import time
from dataclasses import dataclass
from typing import Callable

from tenacity import retry, stop_after_attempt, wait_exponential, before_sleep_log

from mantis_cti.config import CollectionConfig
from mantis_cti.models import CrawlRecord, RawArtifact, SeedSource
from mantis_cti.modules.ingestion.providers import (
    FetchProvider,
    ProviderResponse,
    build_fetch_provider,
)

logger = logging.getLogger("mantis.http")

# Graceful import — SmartHTTPCollector still works without fake_useragent
try:
    from fake_useragent import UserAgent as _FakeUA
    _UA_POOL = _FakeUA(fallback="Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/124.0.0.0 Safari/537.36")
except Exception:
    _UA_POOL = None
    logger.warning("fake_useragent not available — using static UA pool")

_STATIC_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
]


def _random_ua() -> str:
    if _UA_POOL is not None:
        try:
            return str(_UA_POOL.random)
        except Exception:
            pass
    return random.choice(_STATIC_UA_POOL)


def _evasion_headers(ua: str) -> dict[str, str]:
    """Build a realistic browser-like header set."""
    lang = random.choice([
        "en-US,en;q=0.9",
        "en-GB,en;q=0.9",
        "en-US,en;q=0.8,fr;q=0.5",
    ])
    return {
        "User-Agent": ua,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": lang,
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Cache-Control": "max-age=0",
        "DNT": "1",
    }


@dataclass(slots=True)
class FetchResult:
    status_code: int
    final_url: str
    content_type: str
    body: str
    headers: dict[str, str]


class SmartHTTPCollector:
    """
    Hardened HTTP collector for surface-web and non-JS sources.

    Improvements over the legacy StaticHTTPCollector:
      - Per-request User-Agent rotation (fake_useragent or static pool)
      - Full browser-like evasion header set
      - Jitter delay between requests (configurable min/max)
      - Tenacity retries with exponential backoff
      - Pluggable provider (direct / tor_daemon / python_bundle)
    """

    def __init__(
        self,
        timeout: int = 20,
        provider: FetchProvider | None = None,
        config: CollectionConfig | None = None,
        fetcher: Callable[[str, dict[str, str], int], FetchResult] | None = None,
    ) -> None:
        self.timeout = timeout
        self.provider = provider or build_fetch_provider("direct")
        self.config = config or CollectionConfig.from_env()
        self._legacy_fetcher = fetcher

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=1, max=30),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    def _do_fetch(self, url: str) -> ProviderResponse:
        if self._legacy_fetcher is not None:
            result = self._legacy_fetcher(url, {"User-Agent": "MANTIS-CTI/0.1"}, self.timeout)
            return ProviderResponse(
                status_code=result.status_code,
                final_url=result.final_url,
                content_type=result.content_type,
                body=result.body,
                headers=result.headers,
            )
        ua = _random_ua()
        headers = _evasion_headers(ua)
        jitter = random.uniform(self.config.min_jitter, self.config.max_jitter)
        logger.debug(f"SmartHTTPCollector: jitter={jitter:.2f}s UA={ua[:40]}…")
        time.sleep(jitter)
        return self.provider.fetch(url, headers, self.timeout)

    def collect(self, seed: SeedSource) -> tuple[RawArtifact, CrawlRecord]:
        """Fetch `seed.url` and return a (RawArtifact, CrawlRecord) pair."""
        logger.info(f"SmartHTTPCollector → {seed.url}")
        result = self._do_fetch(seed.url)

        record = CrawlRecord(
            source_id=None,
            url=seed.url,
            final_url=result.final_url,
            status_code=result.status_code,
            content_type=result.content_type,
            headers=result.headers,
        )
        artifact = RawArtifact(
            source=seed,
            content=result.body,
            content_type=result.content_type,
            metadata={
                "status_code": result.status_code,
                "final_url": result.final_url,
                "headers": result.headers,
            },
        )
        return artifact, record


# ---------------------------------------------------------------------------
# Backward-compatibility alias
# ---------------------------------------------------------------------------
StaticHTTPCollector = SmartHTTPCollector


def collector_from_mode(mode: str) -> SmartHTTPCollector:
    return SmartHTTPCollector(provider=build_fetch_provider(mode))
