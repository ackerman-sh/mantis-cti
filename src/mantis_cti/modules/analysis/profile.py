"""
Per-run analysis profiles for manual and scheduled collection.

Profiles are carried with a crawl job so module gates are decided per run
instead of by a single global config object.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from mantis_cti.config import AnalysisConfig, get_analysis_config


TOGGLE_KEYS = (
    "steganography",
    "hash_analysis",
    "attack_mapping",
    "semantic_mods",
    "language_detect",
    "nlp_summary",
    "ner",
    "react_agent",
    "cnn_vision",
    "url_embeddings",
)


PRESET_TOGGLES: dict[str, dict[str, bool]] = {
    "speed-watch": {
        "steganography": False,
        "hash_analysis": True,
        "attack_mapping": True,
        "semantic_mods": True,
        "language_detect": True,
        "nlp_summary": False,
        "ner": False,
        "react_agent": False,
        "cnn_vision": False,
        "url_embeddings": False,
    },
    "deep-dive": {
        "steganography": True,
        "hash_analysis": True,
        "attack_mapping": True,
        "semantic_mods": True,
        "language_detect": True,
        "nlp_summary": True,
        "ner": True,
        "react_agent": True,
        "cnn_vision": False,
        "url_embeddings": False,
    },
    "media-aware": {
        "steganography": True,
        "hash_analysis": True,
        "attack_mapping": True,
        "semantic_mods": True,
        "language_detect": True,
        "nlp_summary": False,
        "ner": False,
        "react_agent": False,
        "cnn_vision": True,
        "url_embeddings": False,
    },
}


@dataclass(slots=True)
class AnalysisProfile:
    name: str = "speed-watch"
    analysis_depth: str = "speed-watch"
    max_depth: int = 0
    timeout_ms: int = 60_000
    scope: str = "same_host"
    max_total_urls: int = 1000
    # Deprecated compatibility field. Crawl expansion is not controlled per
    # parent URL anymore; depth + scope + max_total_urls are the active gates.
    max_child_urls: int = 10
    toggles: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def default(cls) -> "AnalysisProfile":
        cfg = get_analysis_config()
        return cls(
            name="default",
            analysis_depth="default",
            toggles={key: bool(getattr(cfg, f"enable_{key}", False)) for key in TOGGLE_KEYS},
        )

    @classmethod
    def from_value(cls, value: "AnalysisProfile | dict[str, Any] | None") -> "AnalysisProfile":
        if isinstance(value, cls):
            return value
        if not value:
            return cls.default()

        name = str(value.get("name") or value.get("analysis_depth") or "speed-watch")
        preset = dict(PRESET_TOGGLES.get(name, PRESET_TOGGLES["speed-watch"]))
        overrides = value.get("toggles") or {}
        for key, enabled in overrides.items():
            if key in TOGGLE_KEYS:
                preset[key] = bool(enabled)

        return cls(
            name=name,
            analysis_depth=str(value.get("analysis_depth") or name),
            max_depth=max(0, min(int(value.get("max_depth", value.get("depth", 0)) or 0), 5)),
            timeout_ms=max(5_000, min(int(value.get("timeout_ms", 60_000) or 60_000), 300_000)),
            scope=str(value.get("scope") or "same_host"),
            max_total_urls=max(1, min(int(value.get("max_total_urls", 1000) or 1000), 1000)),
            max_child_urls=max(0, min(int(value.get("max_child_urls", 10) or 10), 50)),
            toggles=preset,
        )

    def enabled(self, key: str, cfg: AnalysisConfig | None = None) -> bool:
        if key in self.toggles:
            return bool(self.toggles[key])
        cfg = cfg or get_analysis_config()
        return bool(getattr(cfg, f"enable_{key}", False))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
