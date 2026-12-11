"""Unified audit/event recording for the eight log categories.

Every call writes a JSON line to the category's rotating log file and,
depending on the category, persists a structured row in ``audit_logs`` so
investigations do not depend on log files that rotate away.
"""

from __future__ import annotations

import logging
from typing import Any

from app.core.enums import LogCategory
from app.core.logging_setup import get_logger
from app.core.redact import redactor
from app.core.timeutil import utc_iso
from app.database.db import Database, dumps

_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
           "ERROR": logging.ERROR, "CRITICAL": logging.CRITICAL}

# Which categories are persisted to SQLite by default, and from which level.
_PERSIST_MIN_LEVEL: dict[LogCategory, int] = {
    LogCategory.SYSTEM: logging.INFO,
    LogCategory.DETECTION: logging.INFO,
    LogCategory.AI: logging.INFO,
    LogCategory.MODERATION: logging.DEBUG,
    LogCategory.HASH: logging.DEBUG,
    LogCategory.SECURITY: logging.DEBUG,
    LogCategory.API: logging.WARNING,       # only errors / rate limits / retries
    LogCategory.PERFORMANCE: logging.CRITICAL + 1,  # snapshots persisted explicitly
}


class AuditService:
    def __init__(self, db: Database | None = None) -> None:
        self.db = db
        self._loggers = {cat: get_logger(cat) for cat in LogCategory}
        self._sys = self._loggers[LogCategory.SYSTEM]

    def attach_db(self, db: Database) -> None:
        self.db = db

    async def record(
        self,
        category: LogCategory,
        event: str,
        /,
        *,
        level: str = "INFO",
        case_id: str | None = None,
        correlation_id: str | None = None,
        guild_id: int | None = None,
        user_id: int | None = None,
        actor_id: int | None = None,
        message_id: int | None = None,
        persist: bool | None = None,
        **data: Any,
    ) -> None:
        level = level.upper()
        numeric = _LEVELS.get(level, logging.INFO)
        fields = {k: v for k, v in {
            "case_id": case_id, "correlation_id": correlation_id, "guild_id": guild_id,
            "user_id": user_id, "actor_id": actor_id, "message_id": message_id,
        }.items() if v is not None}
        fields.update(data)
        self._loggers[category].log(numeric, event, **fields)

        should_persist = persist if persist is not None else numeric >= _PERSIST_MIN_LEVEL[category]
        if not should_persist or self.db is None:
            return
        try:
            await self.db.insert(
                "INSERT INTO audit_logs(category, event, level, case_id, correlation_id, guild_id, "
                "user_id, actor_id, message_id, data_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (category.value, event[:200], level, case_id, correlation_id, guild_id, user_id,
                 actor_id, message_id, dumps(redactor.value(data)), utc_iso()),
            )
        except Exception as exc:  # noqa: BLE001 - logging must never crash the caller
            self._sys.error("audit_persist_failed", category=category.value, audit_event=event,
                            error=type(exc).__name__)

    async def link_correlation(self, correlation_id: str, case_id: str) -> None:
        """Attach earlier events (e.g. the AI request) to a case created later."""
        if self.db is None:
            return
        try:
            await self.db.execute(
                "UPDATE audit_logs SET case_id = ? WHERE correlation_id = ? AND case_id IS NULL",
                (case_id, correlation_id),
            )
        except Exception as exc:  # noqa: BLE001
            self._sys.error("audit_link_failed", error=type(exc).__name__)

    async def security_event(
        self,
        event_type: str,
        *,
        severity: str = "WARNING",
        guild_id: int | None = None,
        actor_id: int | None = None,
        target: str | None = None,
        case_id: str | None = None,
        **details: Any,
    ) -> None:
        """Security log + dedicated ``security_events`` row."""
        level = {"INFO": "INFO", "WARNING": "WARNING", "CRITICAL": "CRITICAL"}.get(severity, "WARNING")
        await self.record(LogCategory.SECURITY, event_type, level=level, guild_id=guild_id,
                          actor_id=actor_id, case_id=case_id, target=target, **details)
        if self.db is None:
            return
        try:
            await self.db.insert(
                "INSERT INTO security_events(guild_id, event_type, severity, actor_id, target, case_id, "
                "details_json, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (guild_id, event_type[:100], level, actor_id, (target or "")[:200] or None, case_id,
                 dumps(redactor.value(details)), utc_iso()),
            )
        except Exception as exc:  # noqa: BLE001
            self._sys.error("security_event_persist_failed", error=type(exc).__name__)

    # Convenience wrappers ---------------------------------------------------
    async def system(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.SYSTEM, event, level=level, **kw)

    async def detection(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.DETECTION, event, level=level, **kw)

    async def ai(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.AI, event, level=level, **kw)

    async def moderation(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.MODERATION, event, level=level, **kw)

    async def hash(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.HASH, event, level=level, **kw)

    async def api(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.API, event, level=level, **kw)

    async def performance(self, event: str, level: str = "INFO", **kw: Any) -> None:
        await self.record(LogCategory.PERFORMANCE, event, level=level, **kw)
