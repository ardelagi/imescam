"""Plain data structures passed between scanners, the AI layer and the risk engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.enums import Category


@dataclass(frozen=True, slots=True)
class Signal:
    """A single, explainable detection signal. ``weight`` is in [0, 1]."""

    code: str
    weight: float
    detail: str
    source: str  # text | url | spam | hash | image | ai | context
    category: Category | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "weight": round(self.weight, 3),
            "detail": self.detail,
            "source": self.source,
            "category": self.category.value if self.category else None,
        }


def combine_weights(signals: list[Signal]) -> float:
    """Noisy-OR combination: independent weak signals add up, never exceed 1."""
    remaining = 1.0
    for sig in signals:
        w = min(max(sig.weight, 0.0), 0.99)
        remaining *= 1.0 - w
    return round(1.0 - remaining, 4)


@dataclass(slots=True)
class TextScanResult:
    signals: list[Signal] = field(default_factory=list)
    score: float = 0.0
    roleplay_context: bool = False
    context_terms: list[str] = field(default_factory=list)


@dataclass(slots=True)
class UrlInfo:
    original: str
    host: str
    registered_domain: str
    allowlisted: bool = False
    denylisted: bool = False

    def defanged(self) -> str:
        return self.original.replace("http", "hxxp", 1).replace(".", "[.]")


@dataclass(slots=True)
class UrlScanResult:
    urls: list[UrlInfo] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    score: float = 0.0
    truncated: bool = False

    @property
    def unknown_urls(self) -> list[UrlInfo]:
        return [u for u in self.urls if not u.allowlisted]


@dataclass(frozen=True, slots=True)
class ImageHashes:
    phash: str
    dhash: str


@dataclass(slots=True)
class ProcessedImage:
    filename: str
    size_bytes: int
    content_type: str | None = None
    width: int = 0
    height: int = 0
    image_format: str | None = None
    hashes: ImageHashes | None = None
    ai_jpeg: bytes | None = None
    error: str | None = None
    duration_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return self.error is None and self.hashes is not None

    def metadata(self) -> dict[str, Any]:
        return {
            "filename": self.filename[:100],
            "size_bytes": self.size_bytes,
            "content_type": self.content_type,
            "width": self.width,
            "height": self.height,
            "format": self.image_format,
            "phash": self.hashes.phash if self.hashes else None,
            "dhash": self.hashes.dhash if self.hashes else None,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class HashMatch:
    hash_id: int
    algorithm: str
    hash_value: str
    distance: int
    category: str
    image_index: int = 0


@dataclass(slots=True)
class SpamResult:
    repeat_count: int = 0
    channel_count: int = 0
    user_count: int = 0
    signals: list[Signal] = field(default_factory=list)
