from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from mantis_cti.models import CrawlRecord


class CrawlStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(self, record: CrawlRecord) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(record), default=str) + "\n")
