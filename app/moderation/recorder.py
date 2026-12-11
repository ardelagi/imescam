"""Transactional recording of moderation actions (moderation log + case event + DB row)."""

from __future__ import annotations

from typing import Any

from app.core.enums import ActionResult, ModerationAction
from app.core.redact import redactor
from app.core.timeutil import utc_iso
from app.database.db import Database, dumps
from app.services.audit import AuditService


class ModerationRecorder:
    def __init__(self, db: Database, audit: AuditService) -> None:
        self.db = db
        self.audit = audit

    async def record(
        self,
        *,
        case_id: str | None,
        guild_id: int,
        target_user_id: int | None,
        message_id: int | None,
        moderator_id: int | None,
        action: ModerationAction,
        reason: str | None,
        result: ActionResult,
        error: str | None = None,
        details: dict[str, Any] | None = None,
        resolve_status: str | None = None,
    ) -> None:
        """Insert the action row, the case event and (optionally) close the case - atomically."""
        now = utc_iso()
        reason = (reason or "")[:500] or None
        error = redactor.text(error)[:500] if error else None
        async with self.db.transaction() as conn:
            await conn.execute(
                "INSERT INTO moderation_actions(case_id, guild_id, target_user_id, message_id, moderator_id, action, "
                "reason, result, error, details_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, guild_id, target_user_id, message_id, moderator_id, action.value, reason, result.value,
                 error, dumps(details or {}), now),
            )
            if case_id:
                await conn.execute(
                    "INSERT INTO case_events(case_id, event_type, actor_id, data_json, created_at) VALUES (?,?,?,?,?)",
                    (case_id, f"ACTION_{action.value}", moderator_id,
                     dumps({"result": result.value, "reason": reason, "error": error, **(details or {})}), now),
                )
                if resolve_status:
                    await conn.execute(
                        "UPDATE security_cases SET review_status=?, resolved_by=?, resolved_action=?, "
                        "resolution_reason=?, resolved_at=?, locked_by=NULL, locked_at=NULL, updated_at=?, "
                        "result_status=CASE WHEN ?='FALSE_POSITIVE' THEN 'FALSE_POSITIVE' ELSE result_status END "
                        "WHERE case_id=?",
                        (resolve_status, moderator_id, action.value, reason, now, now, resolve_status, case_id),
                    )
        await self.audit.moderation(
            "moderation_action", level="INFO" if result is ActionResult.SUCCESS else "ERROR",
            case_id=case_id, guild_id=guild_id, user_id=target_user_id, message_id=message_id,
            actor_id=moderator_id, target_user_id=target_user_id, moderator_id=moderator_id or "SYSTEM",
            action=action.value, reason=reason, timestamp=now, result=result.value, discord_error=error,
        )
