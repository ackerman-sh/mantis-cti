"""
MANTIS-CTI Fetch Providers
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Network transport abstraction layer.

Modes (set via MANTIS_TOR_MODE or CollectionConfig.dark_web_mode):
  tor_daemon    (DEFAULT) — Routes through local Tor daemon SOCKS5 proxy.
                            Requires `tor` service running on the system.
                            Uses `stem` lib to send NEWNYM every N requests,
                            rotating the exit node circuit automatically.
                            Control port: 9051 (configurable via TorConfig).
  python_bundle (FALLBACK) — Uses `torpy` pure-Python Tor implementation.
                             No system daemon required. Self-sufficient.
                             Auto-falls back to tor_daemon if Python
                             runtime is incompatible with torpy's SSL layer.
  direct        — Plain HTTPS/HTTP, no anonymization.
"""
from __future__ import annotations

import logging
import ssl
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass

import requests
from torpy.http.requests import TorRequests

try:
    from stem import Signal
    from stem.control import Controller
    STEM_AVAILABLE = True
except ImportError:
    STEM_AVAILABLE = False

from mantis_cti.config import TorConfig
from tenacity import retry, stop_after_attempt, wait_exponential, before_sleep_log

logger = logging.getLogger("mantis.providers")


# ---------------------------------------------------------------------------
# Response model
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class ProviderResponse:
    status_code: int
    final_url: str
    content_type: str
    body: str
    headers: dict[str, str]


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class FetchProvider(ABC):
    @abstractmethod
    def fetch(self, url: str, headers: dict[str, str], timeout: int) -> ProviderResponse:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Direct (surface web, no proxy)
# ---------------------------------------------------------------------------

class DirectFetchProvider(FetchProvider):
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=1, max=15),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    def fetch(self, url: str, headers: dict[str, str], timeout: int) -> ProviderResponse:
        response = requests.get(url, headers=headers, timeout=timeout)
        return ProviderResponse(
            status_code=response.status_code,
            final_url=str(response.url),
            content_type=response.headers.get("Content-Type", "application/octet-stream"),
            body=response.text,
            headers=dict(response.headers),
        )


# ---------------------------------------------------------------------------
# Tor Daemon Provider (DEFAULT mode)
# ---------------------------------------------------------------------------

class TorDaemonFetchProvider(FetchProvider):
    """
    Routes all requests through a locally running Tor daemon via SOCKS5.
    Uses class-level counters (thread-safe) so that circuit rotation persists
    across multiple calls even when new instances are created per-request.
    """
    # Class-level shared state — persists across instances
    _global_request_count: int = 0
    _global_lock: threading.Lock = threading.Lock()

    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self._tor_config = tor_config or TorConfig.from_env()

    def renew_identity(self) -> None:
        """Signal Tor control port to rotate the exit circuit (NEWNYM)."""
        if not STEM_AVAILABLE:
            logger.warning("stem package not installed — cannot rotate Tor circuit. "
                           "Install with: pip install stem")
            return
        logger.info("Requesting new Tor circuit (NEWNYM)…")
        try:
            with Controller.from_port(port=self._tor_config.control_port) as ctrl:
                if self._tor_config.control_password:
                    ctrl.authenticate(password=self._tor_config.control_password)
                else:
                    ctrl.authenticate()
                ctrl.signal(Signal.NEWNYM)
                logger.info("Tor circuit rotated successfully.")
        except Exception as exc:
            logger.warning(f"Tor circuit rotation failed (daemon may not be running): {exc}")

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=2, max=20),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    def fetch(self, url: str, headers: dict[str, str], timeout: int) -> ProviderResponse:
        with TorDaemonFetchProvider._global_lock:
            TorDaemonFetchProvider._global_request_count += 1
            count = TorDaemonFetchProvider._global_request_count

        rotate_every = self._tor_config.circuit_rotate_every
        if count % rotate_every == 0:
            self.renew_identity()

        proxies = {
            "http":  f"socks5h://{self._tor_config.socks_host}:{self._tor_config.socks_port}",
            "https": f"socks5h://{self._tor_config.socks_host}:{self._tor_config.socks_port}",
        }
        response = requests.get(url, headers=headers, timeout=timeout, proxies=proxies)
        response_headers = dict(response.headers)
        response_headers["x-mantis-transport"] = "tor_daemon"
        return ProviderResponse(
            status_code=response.status_code,
            final_url=str(response.url),
            content_type=response.headers.get("Content-Type", "application/octet-stream"),
            body=response.text,
            headers=response_headers,
        )


# ---------------------------------------------------------------------------
# Python-bundle Tor Provider (FALLBACK mode)
# ---------------------------------------------------------------------------

class TorPythonFetchProvider(FetchProvider):
    """
    Uses the `torpy` pure-Python Tor implementation — no system daemon.
    Automatically falls back to TorDaemonFetchProvider if:
      - The Python runtime is missing ssl.wrap_socket (newer Python builds)
      - torpy raises any unrecoverable error
    """
    def __init__(self, tor_config: TorConfig | None = None) -> None:
        self._tor_config = tor_config or TorConfig.from_env()
        self._daemon_fallback = TorDaemonFetchProvider(self._tor_config)

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=2, max=20),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    def fetch(self, url: str, headers: dict[str, str], timeout: int) -> ProviderResponse:
        if not hasattr(ssl, "wrap_socket"):
            logger.warning(
                "Pure-Python Tor bundle incompatible with this Python runtime "
                "(ssl.wrap_socket missing). Falling back to tor_daemon SOCKS5 proxy."
            )
            resp = self._daemon_fallback.fetch(url, headers, timeout)
            resp.headers["x-mantis-transport"] = "python_bundle_fallback_to_daemon"
            return resp

        try:
            logger.debug(f"Fetching via torpy python bundle: {url}")
            with TorRequests(hops_count=self._tor_config.hops_count, headers=headers) as tor_req:
                with tor_req.get_session() as session:
                    response = session.get(url, timeout=timeout)
                    response_headers = dict(response.headers)
                    response_headers["x-mantis-transport"] = "python_bundle"
                    return ProviderResponse(
                        status_code=response.status_code,
                        final_url=str(response.url),
                        content_type=response.headers.get(
                            "Content-Type", "application/octet-stream"
                        ),
                        body=response.text,
                        headers=response_headers,
                    )
        except Exception as exc:
            logger.warning(
                f"torpy bundle fetch failed ({exc}); falling back to tor_daemon SOCKS5."
            )
            resp = self._daemon_fallback.fetch(url, headers, timeout)
            resp.headers["x-mantis-transport"] = "python_bundle_fallback_to_daemon"
            return resp


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def build_fetch_provider(
    mode: str | None = None,
    tor_config: TorConfig | None = None,
) -> FetchProvider:
    """
    Construct the appropriate FetchProvider for the given mode.

    Args:
        mode: "tor_daemon" | "python_bundle" | "direct"
              Defaults to TorConfig.from_env().mode if not specified.
        tor_config: Optional pre-built TorConfig; constructed from env if absent.
    """
    cfg = tor_config or TorConfig.from_env()
    selected = (mode or cfg.mode).lower()

    if selected == "tor_daemon":
        logger.debug("Using TorDaemonFetchProvider (localhost SOCKS5 proxy)")
        return TorDaemonFetchProvider(cfg)
    if selected in ("python_bundle", "python"):
        logger.debug("Using TorPythonFetchProvider (pure-Python Tor bundle)")
        return TorPythonFetchProvider(cfg)
    if selected == "direct":
        logger.debug("Using DirectFetchProvider (no anonymization)")
        return DirectFetchProvider()

    raise ValueError(
        f"Unknown fetch provider mode: '{selected}'. "
        "Valid options: 'tor_daemon', 'python_bundle', 'direct'."
    )
