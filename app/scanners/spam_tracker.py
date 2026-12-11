"""Sliding-window detector for repeated scam spam (same content across channels/users)."""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from app.core.enums import Category
from app.core.models import Signal, SpamResult
from app.scanners.text_scanner import normalize_text

_DIGITS = re.compile(r"\d+")


@dataclass(slots=True)
class _Hit:
    ts: float
    user_id: int
    channel_id: int


def content_fingerprint(text: str, image_hashes: list[str] | None = None) -> str:
    """Stable fingerprint tolerant to case, whitespace and changing numbers/invite codes."""
    norm = _DIGITS.sub("#", normalize_text(text).lower())
    blob = norm + "|" + ",".join(sorted(image_hashes or []))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class SpamTracker:
    def __init__(self, window_seconds: int = 120, repeat_threshold: int = 3, max_keys: int = 20000) -> None:
        self.window = window_seconds
        self.threshold = repeat_threshold
        self.max_keys = max_keys
        self._hits: dict[str, deque[_Hit]] = defaultdict(deque)

    def _prune(self, now: float) -> None:
        if len(self._hits) <= self.max_keys:
            return
        cutoff = now - self.window
        for key in [k for k, q in self._hits.items() if not q or q[-1].ts < cutoff]:
            del self._hits[key]

    def observe(self, fingerprint: str, user_id: int, channel_id: int, *, meaningful: bool,
                now: float | None = None) -> SpamResult:
        """Record a message and return spam signals. ``meaningful`` = has text >= 10 chars, a URL or image."""
        now = now if now is not None else time.monotonic()
        result = SpamResult()
        if not meaningful:
            return result
        queue = self._hits[fingerprint]
        cutoff = now - self.window
        while queue and queue[0].ts < cutoff:
            queue.popleft()
        queue.append(_Hit(now, user_id, channel_id))
        self._prune(now)

        user_hits = [h for h in queue if h.user_id == user_id]
        result.repeat_count = len(user_hits)
        result.channel_count = len({h.channel_id for h in user_hits})
        result.user_count = len({h.user_id for h in queue})

        if result.repeat_count >= self.threshold and result.channel_count >= 2:
            result.signals.append(Signal(
                "cross_channel_spam", 0.45,
                f"Same content posted {result.repeat_count}x in {result.channel_count} channels "
                f"within {self.window}s", "spam", Category.SPAM_SCAM,
            ))
        elif result.repeat_count >= self.threshold:
            result.signals.append(Signal(
                "repeated_content", 0.25,
                f"Same content posted {result.repeat_count}x within {self.window}s", "spam", Category.SPAM_SCAM,
            ))
        if result.user_count >= self.threshold:
            result.signals.append(Signal(
                "multi_account_spam", 0.4,
                f"Same content posted by {result.user_count} different accounts within {self.window}s",
                "spam", Category.SPAM_SCAM,
            ))
        return result
