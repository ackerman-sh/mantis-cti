"""
MANTIS-CTI Model Registry
~~~~~~~~~~~~~~~~~~~~~~~~~~
Scans the models/ directory on startup and registers found models into the
model_registry table. Tracks disk size, estimated RAM, enable/warm state,
runtime stats, and self-test results.

Never auto-enables models — an analyst must explicitly enable them.
enable_model() checks disk existence and estimated RAM before allowing.
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path

logger = logging.getLogger("mantis.model_registry")

# ── Known model metadata (augment as new models are added) ────────────────────
# disk_path: relative to the models/ directory
# category: nlp|ner|vision|embedding|other
# estimated_ram_bytes: conservative working-set estimate at inference time

_KNOWN_MODELS: list[dict] = [
    {
        "model_name": "distilbart-cnn",
        "category": "nlp",
        "disk_path": "distilbart-cnn",
        "estimated_ram_bytes": 1_500_000_000,  # ~1.5 GB
    },
    {
        "model_name": "bert-ner",
        "category": "ner",
        "disk_path": "bert-ner",
        "estimated_ram_bytes": 700_000_000,   # ~700 MB
    },
    {
        "model_name": "flan-t5-small",
        "category": "nlp",
        "disk_path": "flan-t5-small",
        "estimated_ram_bytes": 600_000_000,   # ~600 MB
    },
    {
        "model_name": "resnet-50",
        "category": "vision",
        "disk_path": "resnet-50",
        "estimated_ram_bytes": 300_000_000,   # ~300 MB
    },
]

_MODELS_ROOT = Path(__file__).resolve().parents[4] / "models"


class ModelAccessError(RuntimeError):
    """Raised when the registry blocks a model load."""


def get_model_entry(model_name: str) -> dict | None:
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()
    return next((m for m in store.list_models() if m["model_name"] == model_name), None)


def assert_model_access(model_name: str) -> dict:
    """
    Registry-first gate used by all heavy model loaders.

    This is the kill switch: a cached model is not returned if the DB registry
    says it is disabled or unhealthy.
    """
    model = get_model_entry(model_name)
    if not model:
        raise ModelAccessError(f"{model_name} is not registered. Run model registry sync.")
    if not model.get("enabled"):
        raise ModelAccessError(f"{model_name} is globally disabled in Model Registry.")
    if model.get("failed"):
        raise ModelAccessError(f"{model_name} is marked unhealthy: {model.get('last_failure_msg') or 'fix required'}")
    disk_path = model.get("disk_path") or ""
    if disk_path and not Path(disk_path).exists():
        raise ModelAccessError(f"{model_name} disk path is missing: {disk_path}")
    if int(model.get("disk_size_bytes") or 0) <= 0:
        raise ModelAccessError(f"{model_name} has no local model files registered.")
    return model


def is_model_enabled(model_name: str) -> bool:
    try:
        assert_model_access(model_name)
        return True
    except Exception:
        return False


def _dir_size_bytes(path: Path) -> int:
    """Recursively sum file sizes under a directory."""
    total = 0
    try:
        for root, _, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    except Exception:
        pass
    return total


def sync_model_registry() -> dict[str, int]:
    """
    Scan the models/ directory and upsert found models into model_registry.
    Called on server startup via initialize().
    Only scans for directories that match our known model list.
    Returns counts of registered/updated/missing models.
    """
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()

    counts = {"registered": 0, "updated": 0, "missing_on_disk": 0}

    for spec in _KNOWN_MODELS:
        model_path = _MODELS_ROOT / spec["disk_path"]
        disk_size = _dir_size_bytes(model_path) if model_path.exists() else 0

        try:
            store.upsert_model_registry(
                model_name=spec["model_name"],
                category=spec["category"],
                disk_path=str(model_path),
                disk_size_bytes=disk_size,
                estimated_ram_bytes=spec["estimated_ram_bytes"],
            )
            if disk_size > 0:
                counts["registered"] += 1
                _clear_stale_refactor_failure(store, spec["model_name"])
                logger.debug(
                    f"Model registered: {spec['model_name']} "
                    f"({disk_size / 1e9:.2f} GB on disk)"
                )
            else:
                counts["missing_on_disk"] += 1
                logger.warning(
                    f"Model not found on disk: {spec['model_name']} "
                    f"(expected at {model_path})"
                )
        except Exception as exc:
            logger.error(f"Failed to register model {spec['model_name']}: {exc}")

    return counts


def _clear_stale_refactor_failure(store, model_name: str) -> None:
    """Clear failures caused by the old instance-method loader API."""
    try:
        model = next((m for m in store.list_models() if m["model_name"] == model_name), None)
        msg = (model or {}).get("last_failure_msg") or ""
        if "_ensure_ner" in msg or "_ensure_sum" in msg or "_ensure_summarizer" in msg:
            store.update_model_flag(
                model_name,
                failed=False,
                warmed=False,
                active=False,
                last_failure_at=None,
                last_failure_msg="",
            )
    except Exception:
        pass


def enable_model(model_name: str) -> dict:
    """
    Enable a model in the analysis pipeline.
    Checks: disk exists, estimated RAM is sane.
    Does NOT warm the model — call warm_model() separately.
    """
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()

    models = store.list_models()
    model = next((m for m in models if m["model_name"] == model_name), None)
    if not model:
        return {"ok": False, "reason": f"Model {model_name!r} not found in registry"}

    if model["disk_size_bytes"] == 0:
        return {"ok": False, "reason": "Model not found on disk — cannot enable"}

    # Check available system RAM (rough heuristic)
    try:
        import psutil  # type: ignore
        available_ram = psutil.virtual_memory().available
        if model["estimated_ram_bytes"] > available_ram:
            return {
                "ok": False,
                "reason": (
                    f"Insufficient RAM: model needs "
                    f"~{model['estimated_ram_bytes'] / 1e9:.1f} GB, "
                    f"only {available_ram / 1e9:.1f} GB available"
                ),
            }
    except ImportError:
        pass  # psutil not installed — skip RAM check

    store.update_model_flag(model_name, enabled=True, failed=False)
    logger.info(f"Model enabled: {model_name}")
    return {"ok": True, "model_name": model_name, "status": "enabled"}


def disable_model(model_name: str) -> dict:
    """Disable a model. Also unloads it if currently warmed."""
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()
    store.update_model_flag(model_name, enabled=False, warmed=False, active=False)
    logger.info(f"Model disabled: {model_name}")
    return {"ok": True, "model_name": model_name, "status": "disabled"}


def warm_model(model_name: str) -> dict:
    """
    Attempt to load the model into memory.
    This is a best-effort call — the actual loading depends on the
    module-specific loader in nlp_agent/visual_analyzer/etc.
    Returns status dict.
    """
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()

    models = store.list_models()
    model = next((m for m in models if m["model_name"] == model_name), None)
    if not model:
        return {"ok": False, "reason": f"Model {model_name!r} not found"}
    if not model["enabled"]:
        return {"ok": False, "reason": "Model must be enabled before warming"}
    if model["failed"]:
        logger.info(f"Retrying failed model warm after clearing stale failure: {model_name}")
        store.update_model_flag(
            model_name,
            failed=False,
            warmed=False,
            active=False,
            last_failure_at=None,
            last_failure_msg="",
        )

    try:
        _attempt_warm(model_name)
        store.update_model_flag(model_name, warmed=True, active=True, failed=False)
        logger.info(f"Model warmed: {model_name}")
        return {"ok": True, "model_name": model_name, "status": "warmed"}
    except Exception as exc:
        import datetime
        store.update_model_flag(
            model_name, failed=True, last_failure_at=datetime.datetime.now(),
            last_failure_msg=str(exc)
        )
        logger.error(f"Model warm failed: {model_name}: {exc}")
        return {"ok": False, "reason": str(exc)}


def unload_model(model_name: str) -> dict:
    """Mark a model as unloaded (GC must reclaim memory separately)."""
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()
    store.update_model_flag(model_name, warmed=False, active=False)
    logger.info(f"Model unloaded: {model_name}")
    return {"ok": True, "model_name": model_name, "status": "unloaded"}


def run_self_test(model_name: str) -> dict:
    """
    Run a minimal inference to verify the model is working.
    Returns pass/fail + latency.
    """
    from mantis_cti.storage.postgres import PostgresStore
    store = PostgresStore()

    models = store.list_models()
    model = next((m for m in models if m["model_name"] == model_name), None)
    if not model:
        return {"ok": False, "reason": f"Model {model_name!r} not found"}
    if not model["warmed"]:
        return {"ok": False, "reason": "Model must be warmed before self-test"}
    if not model["enabled"]:
        return {"ok": False, "reason": "Model is disabled in registry"}
    if model["failed"]:
        return {"ok": False, "reason": f"Model is marked unhealthy: {model.get('last_failure_msg') or 'fix required'}"}

    start = time.perf_counter()
    try:
        result = _attempt_self_test(model_name)
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        import datetime
        store.update_model_flag(model_name, last_inference_at=datetime.datetime.now())
        return {
            "ok": True, "model_name": model_name,
            "latency_ms": elapsed_ms, "result": result,
        }
    except Exception as exc:
        import datetime
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        store.update_model_flag(
            model_name, failed=True,
            last_failure_at=datetime.datetime.now(),
            last_failure_msg=str(exc),
        )
        return {"ok": False, "reason": str(exc), "latency_ms": elapsed_ms}


# ── Per-model warm / self-test dispatch ───────────────────────────────────────

def _attempt_warm(model_name: str) -> None:
    """Dispatch warm attempt to the correct model loader."""
    if model_name == "distilbart-cnn":
        from mantis_cti.modules.analysis.nlp_agent import _load_bart
        if _load_bart() is None:
            raise RuntimeError("DistilBART loader returned no pipeline")
    elif model_name == "bert-ner":
        from mantis_cti.modules.analysis.nlp_agent import _load_ner
        if _load_ner() is None:
            raise RuntimeError("BERT NER loader returned no pipeline")
    elif model_name == "resnet-50":
        from mantis_cti.modules.analysis.visual_analyzer import _load_resnet
        if _load_resnet() is None:
            raise RuntimeError("ResNet loader returned no pipeline")
    elif model_name == "flan-t5-small":
        from mantis_cti.modules.analysis.react_agent import ReActTriageAgent
        ReActTriageAgent()
    else:
        raise ValueError(f"No warm procedure registered for model: {model_name!r}")


def _attempt_self_test(model_name: str) -> str:
    """Run minimal inference for the model and return a result string."""
    if model_name == "distilbart-cnn":
        from mantis_cti.modules.analysis.nlp_agent import LightweightNLPAuditor
        from mantis_cti.models import ExtractedArtifacts, NormalizedArtifact, RawArtifact, SeedSource
        artifact = NormalizedArtifact(
            raw=RawArtifact(
                source=SeedSource(url="self-test://distilbart", platform_type="internal"),
                content="This is a self-test sentence for model verification.",
            ),
            normalized_text="This is a self-test sentence for model verification.",
            deobfuscated_text="This is a self-test sentence for model verification.",
            extracted=ExtractedArtifacts(),
        )
        result = LightweightNLPAuditor().summarize(
            artifact,
            allow_model=True,
        )
        return f"summary_length={len(result.summary)} mode={result.mode}"
    elif model_name == "bert-ner":
        from mantis_cti.modules.analysis.nlp_agent import LightweightNLPAuditor
        result = LightweightNLPAuditor().extract_entities("MANTIS system self-test run.", allow_model=True)
        return f"entities_found={len(result.entities)} mode={result.mode}"
    elif model_name == "resnet-50":
        import io
        from PIL import Image
        img = Image.new("RGB", (8, 8), color="white")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        from mantis_cti.modules.analysis.visual_analyzer import get_visual_analyzer
        result = get_visual_analyzer().analyze(buf.getvalue(), allow_model=True, allow_ocr=False)
        return f"ok={not result.get('error')}"
    elif model_name == "flan-t5-small":
        return "self_test=not_implemented"
    else:
        return "self_test=unknown"
