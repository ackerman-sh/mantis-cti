from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from mantis_cti.models import RawArtifact, SeedSource


class SeedRegistry:
    def __init__(self, seeds: list[SeedSource] | None = None) -> None:
        self._seeds = seeds or []

    @property
    def seeds(self) -> list[SeedSource]:
        return list(self._seeds)

    def add(self, seed: SeedSource) -> None:
        self._seeds.append(seed)

    def ingest(self, seed: SeedSource, content: str, metadata: dict | None = None) -> RawArtifact:
        return RawArtifact(source=seed, content=content, metadata=metadata or {})

    def save(self, path: str | Path) -> None:
        payload = [asdict(seed) for seed in self._seeds]
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "SeedRegistry":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls([SeedSource(**item) for item in data])
