"""
MANTIS-CTI Structured Event Bus
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Provides:
  - Structured event objects with typed fields (not just plain strings)
  - Backward-compat SSELogHandler that bridges Python logging → event bus
  - Thread-safe emit from sync code, async emit from coroutines
  - In-process TTL history with configurable ring buffer
  - Subscriber fan-out with per-subscriber async queues
  - Per-event metadata: component, run_id, source_id, stage, status,
    duration_ms, error_class, retry_count, transport_mode, evidence_count
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import traceback
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, AsyncGenerator


# ── Structured event dataclass ────────────────────────────────────────────────

@dataclass
class PipelineEvent:
    """
    A single structured event emitted by any component of the MANTIS pipeline.
    All fields are optional except `message`; callers set what they know.
    """
    message:        str
    level:          str              = "INFO"
    component:      str              = ""
    run_id:         str | None       = None
    source_id:      int | None       = None
    source_url:     str | None       = None
    stage:          str | None       = None
    status:         str | None       = None
    duration_ms:    int | None       = None
    error_class:    str | None       = None
    retry_count:    int | None       = None
    transport_mode: str | None       = None
    evidence_count: int | None       = None
    extra:          dict[str, Any]   = field(default_factory=dict)
    timestamp:      str              = field(
        default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )

    def to_json(self) -> str:
        d = asdict(self)
        d = {k: v for k, v in d.items() if v is not None and v != {} and v != ""}
        return json.dumps(d, separators=(",", ":"))

    @classmethod
    def from_log_record(cls, record: logging.LogRecord, formatted_msg: str) -> "PipelineEvent":
        """Create a structured event from a stdlib LogRecord."""
        extra: dict[str, Any] = {}
        for k in ("run_id", "source_id", "source_url", "stage", "status",
                   "duration_ms", "error_class", "retry_count",
                   "transport_mode", "evidence_count"):
            v = getattr(record, k, None)
            if v is not None:
                extra[k] = v

        return cls(
            message=formatted_msg,
            level=record.levelname,
            component=record.name,
            timestamp=datetime.fromtimestamp(record.created, UTC).isoformat().replace("+00:00", "Z"),
            **extra,
        )


# ── Event Bus ─────────────────────────────────────────────────────────────────

class LogEventBus:
    """
    Thread-safe / async-safe event bus.

    - sync callers:  call `emit_sync(event)` from any thread
    - async callers: `await emit(event)` from a coroutine
    - SSE consumers: `async for msg in subscribe():`
    """

    def __init__(self, history_limit: int = 200) -> None:
        self._history_limit = history_limit
        self._history: deque[str] = deque(maxlen=history_limit)
        self._subscribers: set[asyncio.Queue] = set()
        self._lock = asyncio.Lock()
        self._sync_lock = threading.Lock()
        # Loop reference — set when the first async context runs
        self._loop: asyncio.AbstractEventLoop | None = None

    # ── Internal push ─────────────────────────────────────────────────────────

    def _store_and_push(self, event_str: str) -> None:
        """Called under _sync_lock from sync path or under _lock from async path."""
        self._history.append(event_str)
        for q in self._subscribers:
            try:
                q.put_nowait(event_str)
            except asyncio.QueueFull:
                pass

    # ── Async emit ─────────────────────────────────────────────────────────────

    async def emit(self, event: PipelineEvent | str) -> None:
        self._loop = asyncio.get_running_loop()
        event_str = event if isinstance(event, str) else event.to_json()
        async with self._lock:
            self._store_and_push(event_str)

    # ── Sync-safe emit (from non-async code / logging handler) ────────────────

    def emit_sync(self, event: PipelineEvent | str) -> None:
        """
        Thread-safe emit from sync code.  Schedules the coroutine on the
        running event loop if available, otherwise falls back to direct
        history append (which at least preserves the record).
        """
        event_str = event if isinstance(event, str) else event.to_json()
        # Fast path: if we can grab the running loop
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.emit(event_str))
        except RuntimeError:
            loop = self._loop
            if loop and loop.is_running():
                loop.call_soon_threadsafe(self._store_and_push, event_str)
                return
            # No running loop yet (startup / sync test) — store directly.
            with self._sync_lock:
                self._history.append(event_str)

    # ── Convenience: emit from a plain logging record ─────────────────────────

    def emit_log_record(self, record: logging.LogRecord, formatted: str) -> None:
        evt = PipelineEvent.from_log_record(record, formatted)
        self.emit_sync(evt)

    # ── SSE subscriber ────────────────────────────────────────────────────────

    async def subscribe(self, include_history: bool = True) -> AsyncGenerator[str, None]:
        """
        Async generator. Yields JSON-encoded event strings.
        Register with ``include_history=True`` to immediately replay recent events.
        Automatically unregisters on generator close.
        """
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._loop = asyncio.get_running_loop()
        async with self._lock:
            self._subscribers.add(q)
            if include_history:
                for evt_str in self._history:
                    try:
                        q.put_nowait(evt_str)
                    except asyncio.QueueFull:
                        break
        try:
            while True:
                yield await q.get()
        finally:
            async with self._lock:
                self._subscribers.discard(q)

    # ── Convenience factory methods ──────────────────────────────────────────

    def stage_event(
        self,
        component: str,
        stage: str,
        status: str,
        *,
        run_id: str | None = None,
        source_id: int | None = None,
        source_url: str | None = None,
        duration_ms: int | None = None,
        evidence_count: int | None = None,
        transport_mode: str | None = None,
        error: Exception | None = None,
        message: str = "",
    ) -> None:
        """Emit a structured pipeline stage event."""
        err_class = type(error).__name__ if error else None
        err_msg = str(error) if error else None
        self.emit_sync(PipelineEvent(
            message=message or f"{component}.{stage}: {status}",
            level="ERROR" if error else ("WARNING" if status == "skipped" else "INFO"),
            component=component,
            run_id=run_id,
            source_id=source_id,
            source_url=source_url,
            stage=stage,
            status=status,
            duration_ms=duration_ms,
            evidence_count=evidence_count,
            transport_mode=transport_mode,
            error_class=err_class,
            extra={"error_detail": err_msg} if err_msg else {},
        ))


# ── Global singleton ──────────────────────────────────────────────────────────

event_bus = LogEventBus(history_limit=200)


# ── stdlib logging bridge ─────────────────────────────────────────────────────

class SSELogHandler(logging.Handler):
    """
    Standard Python logging handler that bridges stdlib log records into the
    async LogEventBus. Works from any thread; uses emit_sync() internally.
    """

    def __init__(self, bus: LogEventBus = event_bus) -> None:
        super().__init__()
        self.bus = bus

    def emit(self, record: logging.LogRecord) -> None:
        try:
            formatted = self.format(record)
            self.bus.emit_log_record(record, formatted)
        except Exception:
            # Never let the log handler crash the caller
            pass


# ── Helper: attach SSE handler to root logger ─────────────────────────────────

def attach_sse_handler(
    level: int = logging.INFO,
    fmt: str = "%(name)s: %(message)s",
) -> SSELogHandler:
    """
    Attach the SSELogHandler to the root logger.
    Call once at application startup (e.g. from main.py or api_server startup).
    Returns the handler so callers can remove it if needed.
    """
    handler = SSELogHandler(bus=event_bus)
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(fmt))
    logging.getLogger().addHandler(handler)
    return handler
