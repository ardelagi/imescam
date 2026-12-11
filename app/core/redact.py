"""Secret redaction for anything that might reach a log file."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Discord bot / user tokens
    (re.compile(r"[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}"), "[REDACTED_DISCORD_TOKEN]"),
    # Google API keys
    (re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "[REDACTED_GOOGLE_KEY]"),
    # Bearer tokens
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-~+/=]+"), "Bearer [REDACTED]"),
    # header/param style secrets
    (
        re.compile(r"(?i)\b(authorization|x-goog-api-key|api[_-]?key|access[_-]?token|token|password|secret)"
                   r"(\"?\s*[:=]\s*\"?)([^\s\",;&]+)"),
        r"\1\2[REDACTED]",
    ),
    # key= in URLs
    (re.compile(r"(?i)([?&]key=)[^&\s]+"), r"\1[REDACTED]"),
]


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._secrets = sorted({s for s in secrets if s and len(s) >= 6}, key=len, reverse=True)

    def add_secrets(self, secrets: Iterable[str]) -> None:
        merged = set(self._secrets) | {s for s in secrets if s and len(s) >= 6}
        self._secrets = sorted(merged, key=len, reverse=True)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            if secret in value:
                value = value.replace(secret, "[REDACTED]")
        for pattern, repl in _PATTERNS:
            value = pattern.sub(repl, value)
        return value

    def value(self, value: Any, _depth: int = 0) -> Any:
        if _depth > 6:
            return "[TRUNCATED]"
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if isinstance(key, str) and key.lower() in {
                    "authorization", "api_key", "token", "x-goog-api-key", "password", "secret",
                    "gemini_api_key", "discord_token",
                }:
                    out[key] = "[REDACTED]"
                else:
                    out[key] = self.value(item, _depth + 1)
            return out
        if isinstance(value, (list, tuple, set)):
            return [self.value(item, _depth + 1) for item in value]
        return value


redactor = Redactor()
