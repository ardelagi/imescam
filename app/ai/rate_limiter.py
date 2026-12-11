"""Small async primitives: token-bucket rate limiter and TTL cache."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Generic, TypeVar

T = TypeVar("T")


class AsyncRateLimiter:
    """Token bucket: ``rate`` requests per ``per`` seconds, bursts up to ``rate``."""

    def __init__(self, rate: int, per: float = 60.0) -> None:
        self.capacity = float(max(rate, 1))
        self.fill_rate = self.capacity / per
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        self._tokens = min(self.capacity, self._tokens + (now - self._updated) * self.fill_rate)
        self._updated = now

    async def acquire(self, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            async with self._lock:
                self._refill()
                if self._tokens >= 1:
                    self._tokens -= 1
                    return True
                wait = (1 - self._tokens) / self.fill_rate
            if deadline is not None and time.monotonic() + wait > deadline:
                return False
            await asyncio.sleep(min(wait, 5.0))

    @property
    def available(self) -> float:
        self._refill()
        return self._tokens


class TTLCache(Generic[T]):
    def __init__(self, ttl: float, max_items: int = 2048) -> None:
        self.ttl = ttl
        self.max_items = max_items
        self._data: OrderedDict[str, tuple[float, T]] = OrderedDict()

    def get(self, key: str) -> T | None:
        if self.ttl <= 0:
            return None
        item = self._data.get(key)
        if item is None:
            return None
        expires, value = item
        if expires < time.monotonic():
            self._data.pop(key, None)
            return None
        self._data.move_to_end(key)
        return value

    def set(self, key: str, value: T) -> None:
        if self.ttl <= 0:
            return
        self._data[key] = (time.monotonic() + self.ttl, value)
        self._data.move_to_end(key)
        while len(self._data) > self.max_items:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)
