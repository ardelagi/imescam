"""Eight separate, size-rotated, JSON-lines log categories.

Files (under LOG_DIR):
    system.log, detection.log, ai.log, moderation.log, hash.log,
    security.log, api.log, performance.log

Each file rotates at LOG_MAX_BYTES (10 MB) and keeps LOG_BACKUP_COUNT (5)
backups. Important audit events are *also* persisted to SQLite by
``AuditService`` so they survive file rotation.
"""

from __future__ import annotations

import json
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from app.core.enums import LogCategory
from app.core.redact import redactor
from app.core.timeutil import utc_iso

LOGGER_PREFIX = "ime"
_configured = False


class JsonLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": utc_iso(),
            "level": record.levelname,
            "category": getattr(record, "category", record.name),
            "event": redactor.text(record.getMessage()),
        }
        fields = getattr(record, "fields", None)
        if fields:
            payload.update(redactor.value(fields))
        if record.exc_info:
            payload["exception"] = redactor.text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, default=str)


class ConsoleFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        fields = getattr(record, "fields", None) or {}
        extra = " ".join(f"{k}={redactor.value(v)}" for k, v in fields.items())
        category = getattr(record, "category", record.name)
        line = f"{utc_iso()} {record.levelname:<8} [{category}] {redactor.text(record.getMessage())}"
        if extra:
            line = f"{line} {extra}"
        if record.exc_info:
            line = f"{line}\n{redactor.text(self.formatException(record.exc_info))}"
        return line


class CategoryLogger:
    """Thin wrapper: ``log.info("event_name", key=value, ...)``."""

    def __init__(self, category: LogCategory) -> None:
        self.category = category
        self._logger = logging.getLogger(f"{LOGGER_PREFIX}.{category.value}")

    def log(self, level: int, event: str, exc_info: bool = False, **fields: Any) -> None:
        self._logger.log(
            level, event, exc_info=exc_info, extra={"fields": fields, "category": self.category.value}
        )

    def debug(self, event: str, **fields: Any) -> None:
        self.log(logging.DEBUG, event, **fields)

    def info(self, event: str, **fields: Any) -> None:
        self.log(logging.INFO, event, **fields)

    def warning(self, event: str, **fields: Any) -> None:
        self.log(logging.WARNING, event, **fields)

    def error(self, event: str, exc_info: bool = False, **fields: Any) -> None:
        self.log(logging.ERROR, event, exc_info=exc_info, **fields)

    def exception(self, event: str, **fields: Any) -> None:
        self.log(logging.ERROR, event, exc_info=True, **fields)


def get_logger(category: LogCategory | str) -> CategoryLogger:
    return CategoryLogger(LogCategory(category))


def setup_logging(
    log_dir: Path,
    level: str = "INFO",
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
    secrets: list[str] | None = None,
    console: bool = True,
) -> None:
    global _configured
    if secrets:
        redactor.add_secrets(secrets)
    log_dir.mkdir(parents=True, exist_ok=True)
    numeric_level = logging.getLevelName(level.upper())
    formatter = JsonLineFormatter()

    console_handler: logging.Handler | None = None
    if console:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(ConsoleFormatter())
        console_handler.setLevel(numeric_level)

    for category in LogCategory:
        logger = logging.getLogger(f"{LOGGER_PREFIX}.{category.value}")
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        logger.setLevel(numeric_level)
        logger.propagate = False
        file_handler = RotatingFileHandler(
            log_dir / f"{category.value}.log",
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
            delay=True,
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        # Console: system/security always, others only warnings+
        if console_handler is not None:
            if category in (LogCategory.SYSTEM, LogCategory.SECURITY):
                logger.addHandler(console_handler)
            else:
                warn_console = logging.StreamHandler(sys.stdout)
                warn_console.setFormatter(ConsoleFormatter())
                warn_console.setLevel(logging.WARNING)
                logger.addHandler(warn_console)

    # Third-party loggers -> system / api files, never at DEBUG (avoid header dumps)
    system_file = logging.getLogger(f"{LOGGER_PREFIX}.system").handlers[0]
    api_file = logging.getLogger(f"{LOGGER_PREFIX}.api").handlers[0]
    discord_logger = logging.getLogger("discord")
    discord_logger.handlers.clear()
    discord_logger.setLevel(logging.INFO)
    discord_logger.propagate = False
    discord_logger.addHandler(system_file)
    http_logger = logging.getLogger("discord.http")
    http_logger.setLevel(logging.WARNING)
    http_logger.addHandler(api_file)
    for noisy in ("httpx", "httpcore", "google_genai", "google.genai", "urllib3", "aiosqlite", "PIL"):
        noisy_logger = logging.getLogger(noisy)
        noisy_logger.setLevel(logging.WARNING)
        noisy_logger.propagate = False
        noisy_logger.handlers.clear()
        noisy_logger.addHandler(api_file)

    _configured = True


def is_configured() -> bool:
    return _configured
