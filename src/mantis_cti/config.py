"""
MANTIS-CTI Configuration
~~~~~~~~~~~~~~~~~~~~~~~~~
All settings are fully configurable via environment variables.
Dataclasses provide typed, documented defaults for every parameter.
"""
import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_models_dir() -> str:
    return str(Path(__file__).resolve().parents[2] / "models")


# ---------------------------------------------------------------------------
# Triage Weights
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class TriageWeights:
    keyword: int = 2
    credential: int = 4
    network_indicator: int = 3
    crypto: int = 2
    vulnerability: int = 3
    corroboration: int = 2


# ---------------------------------------------------------------------------
# Project / Triage
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class ProjectConfig:
    max_triage_score: int = 10
    supported_platforms: tuple[str, ...] = ("surface_web", "dark_web", "paste", "forum")
    triage: TriageWeights = field(default_factory=TriageWeights)


# ---------------------------------------------------------------------------
# Postgres Database
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class PostgresConfig:
    host: str = "localhost"
    port: int = 5434
    dbname: str = "mantis_cti"
    user: str = "postgres"
    password: str = ""
    application_name: str = "mantis-cti"

    def dsn(self) -> str:
        return (
            f"host={self.host} port={self.port} dbname={self.dbname} "
            f"user={self.user} password={self.password} "
            f"application_name={self.application_name}"
        )

    @classmethod
    def from_env(cls) -> "PostgresConfig":
        return cls(
            host=os.getenv("MANTIS_PG_HOST", "localhost"),
            port=int(os.getenv("MANTIS_PG_PORT", "5434")),
            dbname=os.getenv("MANTIS_PG_DBNAME", "mantis_cti"),
            user=os.getenv("MANTIS_PG_USER", "postgres"),
            password=os.getenv("MANTIS_PG_PASSWORD", ""),
            application_name=os.getenv("MANTIS_PG_APPNAME", "mantis-cti"),
        )


# ---------------------------------------------------------------------------
# Tor Network
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class TorConfig:
    """
    Tor transport configuration.

    Modes:
      tor_daemon    (DEFAULT) — routes through a locally running Tor daemon via SOCKS5
                               proxy at socks_host:socks_port. Requires `tor` installed.
                               Uses `stem` to signal NEWNYM (circuit rotation) automatically.
      python_bundle (FALLBACK) — uses the `torpy` pure-Python Tor implementation.
                               No system daemon required. Falls back to tor_daemon if
                               the Python runtime is incompatible.
    """
    mode: str = "tor_daemon"
    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    control_port: int = 9051
    control_password: str = ""
    hops_count: int = 3
    timeout: int = 30
    circuit_rotate_every: int = 5   # rotate Tor identity every N requests

    @classmethod
    def from_env(cls) -> "TorConfig":
        return cls(
            mode=os.getenv("MANTIS_TOR_MODE", "tor_daemon"),
            socks_host=os.getenv("MANTIS_TOR_SOCKS_HOST", "127.0.0.1"),
            socks_port=int(os.getenv("MANTIS_TOR_SOCKS_PORT", "9050")),
            control_port=int(os.getenv("MANTIS_TOR_CONTROL_PORT", "9051")),
            control_password=os.getenv("MANTIS_TOR_CONTROL_PASS", ""),
            hops_count=int(os.getenv("MANTIS_TOR_HOPS", "3")),
            timeout=int(os.getenv("MANTIS_TOR_TIMEOUT", "30")),
            circuit_rotate_every=int(os.getenv("MANTIS_TOR_ROTATE_EVERY", "5")),
        )


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class CollectionConfig:
    surface_mode: str = "direct"
    dark_web_mode: str = "tor_daemon"
    min_jitter: float = 2.0
    max_jitter: float = 5.0
    max_retries: int = 3
    retry_backoff: float = 2.0

    @classmethod
    def from_env(cls) -> "CollectionConfig":
        tor_cfg = TorConfig.from_env()
        return cls(
            surface_mode=os.getenv("MANTIS_SURFACE_MODE", "direct"),
            dark_web_mode=os.getenv("MANTIS_DARKWEB_MODE", tor_cfg.mode),
            min_jitter=float(os.getenv("MANTIS_MIN_JITTER", "2.0")),
            max_jitter=float(os.getenv("MANTIS_MAX_JITTER", "5.0")),
            max_retries=int(os.getenv("MANTIS_MAX_RETRIES", "3")),
            retry_backoff=float(os.getenv("MANTIS_RETRY_BACKOFF", "2.0")),
        )


# ---------------------------------------------------------------------------
# Ethics / Safety
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class SafetyConfig:
    blocked_patterns: list[str] = field(
        default_factory=lambda: [
            "child exploitation", "child abuse", "exploit kit for sale",
            "illegal substance", "hitman service", "assassination service",
            "csam",
        ]
    )

    @classmethod
    def from_env(cls) -> "SafetyConfig":
        raw = os.getenv("MANTIS_BLOCKED_PATTERNS")
        patterns = (
            json.loads(raw)
            if raw
            else [
            "child exploitation", "child abuse", "exploit kit for sale",
            "illegal substance", "hitman service", "assassination service",
            "csam",
            ]
        )
        return cls(blocked_patterns=patterns)


# ---------------------------------------------------------------------------
# Analysis Mode Toggles
# ---------------------------------------------------------------------------

@dataclass
class AnalysisConfig:
    """
    Fine-grained toggles for each analysis module.

    By default, lightweight modules (regex/hash/steg/ATT&CK/lang) are ON.
    Heavy AI modules (NLP, NER, ReAct, CNN) are OFF until models are downloaded.

    All flags are settable via env vars (1/0 or true/false) and can be
    overridden at runtime via PATCH /api/config/analysis.
    """
    # --- Core (always fast, zero model deps) ---
    enable_steganography: bool = True
    enable_hash_analysis: bool = True
    enable_attack_mapping: bool = True
    enable_semantic_mods: bool = True
    enable_language_detect: bool = True

    # --- AI modules (require model download, higher RAM) ---
    enable_nlp_summary: bool = False    # DistilBART ~870MB disk, ~1.5GB RAM
    enable_ner: bool = False            # BERT NER ~400MB disk, ~700MB RAM
    enable_react_agent: bool = False    # FLAN-T5-Small ~300MB disk, ~600MB RAM
    enable_cnn_vision: bool = False     # ResNet-50 ~100MB disk, ~300MB RAM
    enable_url_embeddings: bool = False # MiniLM ~90MB disk, ~200MB RAM

    # --- Model storage ---
    models_dir: str = _default_models_dir()

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}

    def update(self, **kwargs: object) -> None:
        """Apply a dict of updates to toggles at runtime."""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, bool(value) if not isinstance(value, str) else value)

    @classmethod
    def from_env(cls) -> "AnalysisConfig":
        def _bool(name: str, default: bool) -> bool:
            v = os.getenv(name, "").lower()
            if v in ("1", "true", "yes"):
                return True
            if v in ("0", "false", "no"):
                return False
            return default

        return cls(
            enable_steganography=_bool("MANTIS_ENABLE_STEG", True),
            enable_hash_analysis=_bool("MANTIS_ENABLE_HASH", True),
            enable_attack_mapping=_bool("MANTIS_ENABLE_ATTACK_MAP", True),
            enable_semantic_mods=_bool("MANTIS_ENABLE_SEMANTIC", True),
            enable_language_detect=_bool("MANTIS_ENABLE_LANG", True),
            enable_nlp_summary=_bool("MANTIS_ENABLE_NLP", False),
            enable_ner=_bool("MANTIS_ENABLE_NER", False),
            enable_react_agent=_bool("MANTIS_ENABLE_REACT", False),
            enable_cnn_vision=_bool("MANTIS_ENABLE_CNN", False),
            enable_url_embeddings=_bool("MANTIS_ENABLE_EMBEDDINGS", False),
            models_dir=os.getenv(
                "MANTIS_MODELS_DIR",
                _default_models_dir(),
            ),
        )


# ---------------------------------------------------------------------------
# Monitoring / Scheduler
# ---------------------------------------------------------------------------

@dataclass
class MonitoringConfig:
    """
    Controls the 24/7 background collection scheduler.
    Can be toggled at runtime via PATCH /api/config/monitoring.
    """
    enabled: bool = True
    interval_secs: int = 3600
    max_concurrent_sources: int = 2       # legacy — total limit
    max_concurrent_surface: int = 3       # surface web concurrency cap
    max_concurrent_darkweb: int = 1       # Tor/dark-web concurrency cap

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    def update(self, **kwargs: object) -> None:
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)

    @classmethod
    def from_env(cls) -> "MonitoringConfig":
        return cls(
            enabled=os.getenv("MANTIS_MONITORING_ENABLED", "true").lower()
            not in ("0", "false", "no"),
            interval_secs=int(os.getenv("MANTIS_SCHEDULER_INTERVAL", "3600")),
            max_concurrent_sources=int(os.getenv("MANTIS_MAX_WORKERS", "2")),
            max_concurrent_surface=int(os.getenv("MANTIS_MAX_SURFACE", "3")),
            max_concurrent_darkweb=int(os.getenv("MANTIS_MAX_DARKWEB", "1")),
        )


# ---------------------------------------------------------------------------
# Runtime singletons — shared mutable state accessible across modules
# ---------------------------------------------------------------------------

_analysis_cfg: AnalysisConfig | None = None
_monitoring_cfg: MonitoringConfig | None = None


def get_analysis_config() -> AnalysisConfig:
    global _analysis_cfg
    if _analysis_cfg is None:
        _analysis_cfg = AnalysisConfig.from_env()
    return _analysis_cfg


def get_monitoring_config() -> MonitoringConfig:
    global _monitoring_cfg
    if _monitoring_cfg is None:
        _monitoring_cfg = MonitoringConfig.from_env()
    return _monitoring_cfg
