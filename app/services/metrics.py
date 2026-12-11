"""In-process performance metrics with periodic snapshots to the performance log."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

try:  # optional
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]


@dataclass(slots=True)
class _Window:
    values: deque[float] = field(default_factory=lambda: deque(maxlen=500))

    def add(self, value: float) -> None:
        self.values.append(value)

    def summary(self) -> dict[str, float | None]:
        if not self.values:
            return {"avg_ms": None, "p95_ms": None, "max_ms": None}
        ordered = sorted(self.values)
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        return {"avg_ms": round(sum(ordered) / len(ordered), 1), "p95_ms": round(p95, 1),
                "max_ms": round(ordered[-1], 1)}


class Metrics:
    TIMERS = ("total", "text", "url", "image", "ai")

    def __init__(self) -> None:
        self.started_at = time.time()
        self.timers = {name: _Window() for name in self.TIMERS}
        self.counters: dict[str, int] = {
            "messages_seen": 0, "messages_scanned": 0, "scan_errors": 0, "cases_created": 0,
            "auto_deleted": 0, "queue_dropped": 0, "duplicates_skipped": 0, "exempt_skipped": 0,
        }
        self._last_snapshot_counters = dict(self.counters)
        self._process = psutil.Process() if psutil else None
        if self._process:
            self._process.cpu_percent(None)

    def incr(self, name: str, value: int = 1) -> None:
        self.counters[name] = self.counters.get(name, 0) + value

    def observe(self, timer: str, ms: float) -> None:
        self.timers[timer].add(ms)

    def resources(self) -> dict[str, Any]:
        if not self._process:
            return {}
        try:
            mem = self._process.memory_info().rss
            return {"cpu_percent": self._process.cpu_percent(None), "memory_rss_mb": round(mem / 1048576, 1)}
        except Exception:  # noqa: BLE001
            return {}

    def snapshot(self, queue_size: int) -> dict[str, Any]:
        delta = {k: v - self._last_snapshot_counters.get(k, 0) for k, v in self.counters.items()}
        self._last_snapshot_counters = dict(self.counters)
        scanned = delta.get("messages_scanned", 0)
        return {
            "queue_size": queue_size,
            "uptime_s": int(time.time() - self.started_at),
            "interval_counts": delta,
            "totals": dict(self.counters),
            "error_rate": round(delta.get("scan_errors", 0) / scanned, 4) if scanned else 0.0,
            "durations": {name: window.summary() for name, window in self.timers.items()},
            **self.resources(),
        }
