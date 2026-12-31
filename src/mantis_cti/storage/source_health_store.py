"""
Compatibility adapter for source health storage.

The canonical implementation lives in PostgresStore. This module keeps the
planned source_health_store.py contract without duplicating SQL logic.
"""
from __future__ import annotations

from typing import Any

from mantis_cti.storage.postgres import PostgresStore


class SourceHealthStore:
    def __init__(self, store: PostgresStore | None = None) -> None:
        self.store = store or PostgresStore()

    def upsert(self, source_id: int, **updates: Any) -> None:
        self.store.upsert_source_health(source_id, **updates)

    def get(self, source_id: int) -> dict | None:
        return self.store.get_source_health(source_id)


def upsert_source_health(source_id: int, **updates: Any) -> None:
    SourceHealthStore().upsert(source_id, **updates)


def get_source_health(source_id: int) -> dict | None:
    return SourceHealthStore().get(source_id)
