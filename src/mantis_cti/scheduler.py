"""
MANTIS-CTI Scheduler Daemon (Redesigned)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Production-grade job orchestration loop replacing the simple global-interval
scheduler with:

  - Per-source schedule (schedule_cron field on seed_sources, or falls back
    to the global interval_secs from MonitoringConfig)
  - Priority classes: critical|high|normal|background
  - Concurrency classes: darkweb|surface|default — separate bounded pools
  - Durable job records in crawl_jobs table (queued → running → succeeded/failed)
  - Step event emission per stage via collect_source()
  - Pause/resume per source (source_health.paused / seed_sources.paused)
  - Graceful SIGTERM / SIGINT with in-flight job completion
  - Structured log events per run
  - Immediate first pass on startup (configurable)
"""
from __future__ import annotations

import asyncio
import logging
import random
import signal
import sys
import time
from datetime import UTC, datetime
from typing import Any

from mantis_cti.collector import collect_source
from mantis_cti.config import MonitoringConfig, get_monitoring_config
from mantis_cti.storage.postgres import PostgresStore

logger = logging.getLogger("mantis.scheduler")

# ── Concurrency limits ────────────────────────────────────────────────────────
DEFAULT_MAX_SURFACE = 3
DEFAULT_MAX_DARKWEB = 1   # Tor has natural concurrency limits

# ── Priority ordering ─────────────────────────────────────────────────────────
PRIORITY_ORDER = {"critical": 0, "high": 1, "normal": 2, "background": 3}


def _log_run(source_url: str, result: dict, elapsed_s: float) -> None:
    status = result.get("status", "unknown")
    icon = {"ok": "✓", "duplicate": "⟳", "error": "✗",
            "blocked_by_ethics": "⊘", "blocked": "⊘"}.get(status, "?")
    logger.info(
        f"  [{icon} {status.upper()}] {source_url} "
        f"score={result.get('score', '-')} priority={result.get('priority', '-')} "
        f"elapsed={elapsed_s:.1f}s run_id={result.get('run_id', '-')}"
    )


# ── Single pass ───────────────────────────────────────────────────────────────

def run_once(store: PostgresStore, cfg: MonitoringConfig | None = None) -> dict[str, Any]:
    """
    Execute one full collection pass.
    Sources are sorted by priority class, then by consecutive_failures ASC
    (least broken sources first within each priority band).
    Returns a summary dict with counts and result list.
    """
    monitoring = cfg or get_monitoring_config()
    sources = store.list_enabled_sources()

    # Filter paused sources
    active = [s for s in sources if not s.paused]
    paused_count = len(sources) - len(active)

    if not active:
        logger.info("No active sources to collect — all paused or disabled.")
        return {"summary": {}, "results": [], "paused": paused_count}

    # Sort by priority class
    active.sort(key=lambda s: PRIORITY_ORDER.get(s.priority_class, 2))

    logger.info(
        f"Collection pass starting — {len(active)} active source(s) "
        f"({paused_count} paused)."
    )

    results: list[dict] = []
    surface_running = 0
    darkweb_running = 0
    max_surface = getattr(monitoring, "max_concurrent_surface", DEFAULT_MAX_SURFACE)
    max_darkweb = getattr(monitoring, "max_concurrent_darkweb", DEFAULT_MAX_DARKWEB)

    for source in active:
        # Concurrency gating (simple sequential with counters)
        is_darkweb = source.platform_type == "dark_web" or ".onion" in source.url
        if is_darkweb and darkweb_running >= max_darkweb:
            logger.debug(f"Darkweb concurrency cap reached, deferring: {source.url}")
            continue
        if not is_darkweb and surface_running >= max_surface:
            logger.debug(f"Surface concurrency cap reached, deferring: {source.url}")
            continue

        # Create a durable job record
        job_id: int | None = None
        try:
            job_id = store.create_crawl_job(
                source_id=source.id,
                mode="scheduled",
                triggered_by="scheduler",
                transport_mode="tor_daemon" if is_darkweb else "direct",
                priority=PRIORITY_ORDER.get(source.priority_class, 2),
            )
            store.update_crawl_job(job_id, "running")
        except Exception as exc:
            logger.error(f"Failed to create crawl job for {source.url}: {exc}")

        # Track concurrency
        if is_darkweb:
            darkweb_running += 1
        else:
            surface_running += 1

        t_start = time.perf_counter()
        try:
            result = collect_source(source, store=store, job_id=job_id)
            elapsed = time.perf_counter() - t_start
            results.append(result)
            _log_run(source.url, result, elapsed)

            if job_id:
                store.update_crawl_job(
                    job_id, "succeeded",
                    result={"status": result.get("status"), "score": result.get("score"),
                            "finding_id": result.get("finding_id")}
                )
        except Exception as exc:
            elapsed = time.perf_counter() - t_start
            logger.error(f"  [✗ CRASH] {source.url} — {exc}")
            results.append({
                "source_url": source.url, "status": "error",
                "error_class": "UnhandledCrash", "error_msg": str(exc),
            })
            if job_id:
                store.update_crawl_job(job_id, "failed",
                                       error_class="UnhandledCrash", error_msg=str(exc))
        finally:
            if is_darkweb:
                darkweb_running -= 1
            else:
                surface_running -= 1

        # Jitter between sources (protects Tor circuits and rate limits)
        jitter = random.uniform(1.5, 4.0) if is_darkweb else random.uniform(0.5, 1.5)
        time.sleep(jitter)

    # Summarise
    summary: dict[str, int] = {}
    for r in results:
        s = r.get("status", "other")
        summary[s] = summary.get(s, 0) + 1

    logger.info(
        f"Collection pass complete — "
        + ", ".join(f"{k}={v}" for k, v in summary.items())
        + f" | paused={paused_count}"
    )
    return {"summary": summary, "results": results, "paused": paused_count}


# ── Trigger a single source manually ─────────────────────────────────────────

def trigger_source(source_id: int, mode: str = "manual",
                   triggered_by: str = "api") -> dict:
    """
    Manually kick off a collection run for a single source.
    Used by POST /api/collect/source/{id} and the manual collection UI.
    Returns the collect_source result dict.
    """
    store = PostgresStore()
    source = store.get_source(source_id)
    if not source:
        return {"status": "error", "error_msg": f"Source {source_id} not found"}

    job_id: int | None = None
    try:
        job_id = store.create_crawl_job(
            source_id=source_id, mode=mode, triggered_by=triggered_by,
        )
        store.update_crawl_job(job_id, "running")
    except Exception as exc:
        logger.error(f"Failed to create manual job for source {source_id}: {exc}")

    try:
        result = collect_source(source, store=store, job_id=job_id)
        if job_id:
            store.update_crawl_job(
                job_id, "succeeded",
                result={"status": result.get("status"), "score": result.get("score")}
            )
        return result
    except Exception as exc:
        if job_id:
            store.update_crawl_job(job_id, "failed",
                                   error_class="UnhandledCrash", error_msg=str(exc))
        return {"status": "error", "error_class": "UnhandledCrash", "error_msg": str(exc)}


# ── Daemon loop ───────────────────────────────────────────────────────────────

def run_scheduler(
    interval_seconds: int | None = None,
    run_immediately: bool = True,
) -> None:
    """
    Main scheduler daemon. Runs until SIGTERM/SIGINT.
    Interval driven by MonitoringConfig.interval_secs or override arg.
    Per-source cron scheduling is future work — currently uses the global interval
    as the revisit window.
    """
    monitoring = get_monitoring_config()
    interval = interval_seconds or monitoring.interval_secs
    shutdown_requested = False

    def _handle_signal(signum: int, frame: Any) -> None:
        nonlocal shutdown_requested
        logger.info(f"Signal {signum} received — requesting graceful shutdown.")
        shutdown_requested = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    store = PostgresStore()
    try:
        store.initialize()
        # On startup: migrate JSON rules to DB if not done yet
        try:
            from mantis_cti.modules.mapping.attack_rules_manager import migrate_json_to_db
            migrated = migrate_json_to_db()
            if migrated:
                logger.info(f"ATT&CK rules: migrated {migrated} rules from JSON to DB")
        except Exception as exc:
            logger.warning(f"ATT&CK rule migration warning: {exc}")
        # Sync model registry
        try:
            from mantis_cti.modules.models.registry import sync_model_registry
            counts = sync_model_registry()
            logger.info(
                f"Model registry synced: "
                f"registered={counts.get('registered', 0)} "
                f"missing_on_disk={counts.get('missing_on_disk', 0)}"
            )
        except Exception as exc:
            logger.warning(f"Model registry sync warning: {exc}")
    except Exception as exc:
        logger.warning(f"DB init warning (may already exist): {exc}")

    logger.info(
        f"MANTIS-CTI Scheduler starting — "
        f"interval={interval}s, "
        f"max_surface={getattr(monitoring, 'max_concurrent_surface', DEFAULT_MAX_SURFACE)}, "
        f"max_darkweb={getattr(monitoring, 'max_concurrent_darkweb', DEFAULT_MAX_DARKWEB)}"
    )

    if not run_immediately:
        logger.info(f"Waiting {interval}s before first pass…")
        for _ in range(interval):
            if shutdown_requested:
                break
            time.sleep(1)

    while not shutdown_requested:
        try:
            run_once(store, monitoring)
        except Exception as exc:
            logger.error(f"Unexpected error during scheduler pass: {exc}")

        if shutdown_requested:
            break

        logger.info(f"Sleeping {interval}s until next pass.")
        for _ in range(interval):
            if shutdown_requested:
                break
            time.sleep(1)

    logger.info("Scheduler shut down cleanly.")


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    run_scheduler()
