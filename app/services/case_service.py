"""Security case management: one case per Discord message, all events linked by Case ID."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from zoneinfo import ZoneInfo

import aiosqlite

from app.core.enums import ResultStatus, ReviewStatus, RiskLevel
from app.core.timeutil import local_day_stamp, utc_iso, utc_iso_ago
from app.database.db import Database, dumps, loads

CASE_ID_RE = re.compile(r"^IME-\d{8}-\d{6}$")
LOCK_STALE_SECONDS = 300


def is_valid_case_id(value: str) -> bool:
    return bool(CASE_ID_RE.match(value or ""))


@dataclass(slots=True)
class CaseDraft:
    guild_id: int
    channel_id: int
    message_id: int
    user_id: int
    username: str | None
    category: str
    result_status: str
    risk_level: str
    risk_score: float
    confidence: float | None
    priority: str
    signals: list[dict[str, Any]]
    ai_summary: str | None
    ai_status: str | None
    content_excerpt: str | None
    urls: list[str]
    attachments: list[dict[str, Any]]
    hash_matched: bool = False
    matched_hash_id: int | None = None


async def next_case_id(conn: aiosqlite.Connection, tz: ZoneInfo) -> str:
    """Allocate IME-YYYYMMDD-NNNNNN atomically (call inside a transaction)."""
    day = local_day_stamp(tz)
    cursor = await conn.execute(
        "INSERT INTO case_counters(day, last_value) VALUES (?, 1) "
        "ON CONFLICT(day) DO UPDATE SET last_value = last_value + 1 RETURNING last_value",
        (day,),
    )
    row = await cursor.fetchone()
    await cursor.close()
    return f"IME-{day}-{int(row[0]):06d}"


_SEVERITY = {ResultStatus.SAFE.value: 0, ResultStatus.UNKNOWN.value: 1, ResultStatus.SUSPICIOUS.value: 2,
             ResultStatus.SCAM.value: 3}


class CaseService:
    def __init__(self, db: Database, tz: ZoneInfo) -> None:
        self.db = db
        self.tz = tz

    async def create_or_update(self, draft: CaseDraft) -> tuple[str, bool]:
        """Return (case_id, created). Re-scans of the same message update the existing case."""
        now = utc_iso()
        async with self.db.transaction() as conn:
            cursor = await conn.execute(
                "SELECT case_id, result_status, review_status FROM security_cases "
                "WHERE guild_id = ? AND message_id = ?",
                (draft.guild_id, draft.message_id),
            )
            existing = await cursor.fetchone()
            await cursor.close()
            if existing is not None:
                case_id = existing["case_id"]
                escalate = _SEVERITY.get(draft.result_status, 0) > _SEVERITY.get(existing["result_status"], 0)
                if escalate and existing["review_status"] == ReviewStatus.PENDING.value:
                    await conn.execute(
                        "UPDATE security_cases SET category=?, result_status=?, risk_level=?, risk_score=?, "
                        "confidence=?, priority=?, signals_json=?, ai_summary=?, ai_status=?, updated_at=? "
                        "WHERE case_id=?",
                        (draft.category, draft.result_status, draft.risk_level, draft.risk_score,
                         draft.confidence, draft.priority, dumps(draft.signals), draft.ai_summary,
                         draft.ai_status, now, case_id),
                    )
                await self._event(conn, case_id, "RESCAN", None, {
                    "result_status": draft.result_status, "risk_level": draft.risk_level,
                    "risk_score": draft.risk_score, "escalated": escalate,
                })
                return case_id, False

            case_id = await next_case_id(conn, self.tz)
            await conn.execute(
                "INSERT INTO security_cases(case_id, guild_id, channel_id, message_id, user_id, username, "
                "category, result_status, risk_level, risk_score, confidence, priority, signals_json, ai_summary, "
                "ai_status, content_excerpt, urls_json, attachments_json, hash_matched, matched_hash_id, "
                "review_status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, draft.guild_id, draft.channel_id, draft.message_id, draft.user_id,
                 (draft.username or "")[:100], draft.category, draft.result_status, draft.risk_level,
                 draft.risk_score, draft.confidence, draft.priority, dumps(draft.signals), draft.ai_summary,
                 draft.ai_status, draft.content_excerpt, dumps(draft.urls), dumps(draft.attachments),
                 int(draft.hash_matched), draft.matched_hash_id, ReviewStatus.PENDING.value, now, now),
            )
            await self._event(conn, case_id, "DETECTED", None, {
                "result_status": draft.result_status, "category": draft.category,
                "risk_level": draft.risk_level, "risk_score": draft.risk_score,
                "confidence": draft.confidence, "ai_status": draft.ai_status,
                "signals": [s.get("code") for s in draft.signals],
            })
            return case_id, True

    @staticmethod
    async def _event(conn: aiosqlite.Connection, case_id: str, event_type: str, actor_id: int | None,
                     data: dict[str, Any]) -> None:
        await conn.execute(
            "INSERT INTO case_events(case_id, event_type, actor_id, data_json, created_at) VALUES (?,?,?,?,?)",
            (case_id, event_type, actor_id, dumps(data), utc_iso()),
        )

    async def add_event(self, case_id: str, event_type: str, actor_id: int | None = None,
                        data: dict[str, Any] | None = None) -> None:
        await self.db.insert(
            "INSERT INTO case_events(case_id, event_type, actor_id, data_json, created_at) VALUES (?,?,?,?,?)",
            (case_id, event_type, actor_id, dumps(data or {}), utc_iso()),
        )

    async def get(self, case_id: str) -> dict[str, Any] | None:
        if not is_valid_case_id(case_id):
            return None
        row = await self.db.fetchone("SELECT * FROM security_cases WHERE case_id = ?", (case_id,))
        return _case_dict(row) if row else None

    async def get_by_message(self, guild_id: int, message_id: int) -> dict[str, Any] | None:
        row = await self.db.fetchone("SELECT * FROM security_cases WHERE guild_id=? AND message_id=?",
                                     (guild_id, message_id))
        return _case_dict(row) if row else None

    async def set_alert_message(self, case_id: str, channel_id: int, message_id: int) -> None:
        await self.db.execute(
            "UPDATE security_cases SET alert_channel_id=?, alert_message_id=?, updated_at=? WHERE case_id=?",
            (channel_id, message_id, utc_iso(), case_id),
        )

    async def mark_auto_deleted(self, case_id: str) -> None:
        await self.db.execute("UPDATE security_cases SET auto_deleted=1, updated_at=? WHERE case_id=?",
                              (utc_iso(), case_id))

    # ----------------------------------------------------------- review locking
    async def claim(self, case_id: str, moderator_id: int) -> bool:
        """Atomically move PENDING -> IN_PROGRESS. Prevents double-clicks / concurrent moderators."""
        stale = utc_iso_ago(seconds=LOCK_STALE_SECONDS)
        count = await self.db.execute(
            "UPDATE security_cases SET review_status='IN_PROGRESS', locked_by=?, locked_at=?, updated_at=? "
            "WHERE case_id=? AND (review_status='PENDING' OR (review_status='IN_PROGRESS' AND locked_at < ?))",
            (moderator_id, utc_iso(), utc_iso(), case_id, stale),
        )
        return count == 1

    async def release(self, case_id: str, moderator_id: int) -> None:
        await self.db.execute(
            "UPDATE security_cases SET review_status='PENDING', locked_by=NULL, locked_at=NULL, updated_at=? "
            "WHERE case_id=? AND review_status='IN_PROGRESS' AND locked_by=?",
            (utc_iso(), case_id, moderator_id),
        )

    async def release_stale_locks(self) -> int:
        return await self.db.execute(
            "UPDATE security_cases SET review_status='PENDING', locked_by=NULL, locked_at=NULL "
            "WHERE review_status='IN_PROGRESS' AND locked_at < ?",
            (utc_iso_ago(seconds=LOCK_STALE_SECONDS),),
        )

    async def list_pending(self, guild_id: int, limit: int = 10) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT * FROM security_cases WHERE guild_id=? AND review_status IN ('PENDING','IN_PROGRESS') "
            "ORDER BY CASE priority WHEN 'HIGH' THEN 0 WHEN 'NORMAL' THEN 1 ELSE 2 END, created_at DESC LIMIT ?",
            (guild_id, limit),
        )
        return [_case_dict(r) for r in rows]

    async def history(self, case_id: str) -> dict[str, list[dict[str, Any]]]:
        events = await self.db.fetchall(
            "SELECT event_type, actor_id, data_json, created_at FROM case_events WHERE case_id=? ORDER BY id",
            (case_id,))
        actions = await self.db.fetchall(
            "SELECT action, moderator_id, reason, result, error, created_at FROM moderation_actions "
            "WHERE case_id=? ORDER BY id", (case_id,))
        audits = await self.db.fetchall(
            "SELECT category, event, level, actor_id, data_json, created_at FROM audit_logs WHERE case_id=? "
            "ORDER BY id", (case_id,))
        security = await self.db.fetchall(
            "SELECT event_type, severity, actor_id, details_json, created_at FROM security_events "
            "WHERE case_id=? ORDER BY id", (case_id,))
        return {
            "events": [dict(r) | {"data": loads(r["data_json"], {})} for r in events],
            "actions": [dict(r) for r in actions],
            "audit": [dict(r) | {"data": loads(r["data_json"], {})} for r in audits],
            "security": [dict(r) | {"details": loads(r["details_json"], {})} for r in security],
        }


def _case_dict(row: aiosqlite.Row) -> dict[str, Any]:
    data = dict(row)
    data["signals"] = loads(data.pop("signals_json", None), [])
    data["urls"] = loads(data.pop("urls_json", None), [])
    data["attachments"] = loads(data.pop("attachments_json", None), [])
    return data


__all__ = ["CaseDraft", "CaseService", "is_valid_case_id", "next_case_id", "RiskLevel"]
