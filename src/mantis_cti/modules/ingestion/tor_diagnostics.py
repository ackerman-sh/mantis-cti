from __future__ import annotations

import ssl
import os
from typing import TypedDict

from mantis_cti.config import CollectionConfig, TorConfig
from mantis_cti.modules.ingestion.providers import TorDaemonFetchProvider


class DiagnosticTarget(TypedDict):
    label: str
    url: str


DIAGNOSTIC_TARGETS: tuple[DiagnosticTarget, ...] = (
    {
        "label": "Tor egress check",
        "url": "https://check.torproject.org/api/ip",
    },
    {
        "label": "Ahmia onion",
        "url": "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/",
    },
    {
        "label": "DuckDuckGo onion",
        "url": "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
    },
)


def run_tor_diagnostics(
    tor_config: TorConfig | None = None,
    collection_config: CollectionConfig | None = None,
    include_onion_targets: bool = True,
) -> dict:
    tor_cfg = tor_config or TorConfig.from_env()
    collection_cfg = collection_config or CollectionConfig.from_env()
    provider = TorDaemonFetchProvider(tor_cfg)
    results: list[dict] = []
    timeout = max(1, min(tor_cfg.timeout, int(os.getenv("MANTIS_TOR_DIAG_TIMEOUT", "6"))))
    targets = DIAGNOSTIC_TARGETS if include_onion_targets else DIAGNOSTIC_TARGETS[:1]

    for target in targets:
        try:
            response = provider.fetch(
                target["url"],
                headers={"User-Agent": "MANTIS-CTI/tor-diagnostics"},
                timeout=timeout,
            )
            results.append(
                {
                    "label": target["label"],
                    "url": target["url"],
                    "status": "ok",
                    "status_code": response.status_code,
                    "transport": response.headers.get("x-mantis-transport", "tor_daemon"),
                    "content_type": response.content_type,
                    "final_url": response.final_url,
                }
            )
        except Exception as exc:  # pragma: no cover - exercised in live runs
            results.append(
                {
                    "label": target["label"],
                    "url": target["url"],
                    "status": "error",
                    "error": str(exc),
                }
            )

    socks_ready = bool(results and results[0]["status"] == "ok")
    failed_targets = [item for item in results if item["status"] != "ok"]

    return {
        "selected_mode": tor_cfg.mode,
        "surface_mode": collection_cfg.surface_mode,
        "dark_web_mode": collection_cfg.dark_web_mode,
        "python_bundle_supported": hasattr(ssl, "wrap_socket"),
        "python_bundle_fallback": not hasattr(ssl, "wrap_socket"),
        "tor_available": socks_ready,
        "socks_ready": socks_ready,
        "daemon_ready": all(item["status"] == "ok" for item in results),
        "socks_proxy": f"{tor_cfg.socks_host}:{tor_cfg.socks_port}",
        "timeout_secs": timeout,
        "deep_check": include_onion_targets,
        "target_failures": len(failed_targets),
        "degraded_reason": failed_targets[0]["error"] if failed_targets else "",
        "targets": results,
    }
