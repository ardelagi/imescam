"""Moderator-approved actions. Nothing in here is ever triggered by the AI.

Flow for every button:
  precheck (role, permissions, hierarchy, case pending) -> confirmation modal ->
  precheck again -> atomic claim (double-click guard) -> Discord API call ->
  transactional record (+ resolve) -> refresh report (buttons disabled).
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

import discord

from app.core.enums import ActionResult, ModerationAction, ReviewStatus
from app.moderation.permissions import check_action_permissions, check_hierarchy, is_moderator
from app.services.case_service import is_valid_case_id

if TYPE_CHECKING:
    from app.bot import AntiScamBot

RESOLVE_STATUS = {
    ModerationAction.DELETE_MESSAGE: ReviewStatus.RESOLVED,
    ModerationAction.TIMEOUT_MEMBER: ReviewStatus.RESOLVED,
    ModerationAction.BAN_MEMBER: ReviewStatus.RESOLVED,
    ModerationAction.FALSE_POSITIVE: ReviewStatus.FALSE_POSITIVE,
    ModerationAction.DISMISS_REPORT: ReviewStatus.DISMISSED,
}


class ModerationExecutor:
    def __init__(self, bot: AntiScamBot) -> None:
        self.bot = bot

    @property
    def ctx(self):  # noqa: ANN201
        return self.bot.ctx

    async def _resolve_channel(self, channel_id: int) -> Any:
        channel = self.bot.get_channel(channel_id)
        if channel is None:
            try:
                channel = await self.bot.fetch_channel(channel_id)
            except discord.HTTPException:
                return None
        return channel

    async def precheck(self, interaction: discord.Interaction, case_id: str, action: ModerationAction
                       ) -> tuple[str | None, dict[str, Any] | None]:
        settings = self.ctx.settings
        guild = interaction.guild
        user = interaction.user
        if guild is None or guild.id != settings.discord_guild_id or not isinstance(user, discord.Member):
            return "This action is only available inside the configured server.", None
        if not is_moderator(user, settings):
            await self.ctx.audit.security_event(
                "unauthorized_button_interaction", severity="WARNING", guild_id=guild.id, actor_id=user.id,
                target=case_id, case_id=case_id if is_valid_case_id(case_id) else None, action=action.value)
            return "⛔ You are not allowed to review security cases.", None
        case = await self.ctx.cases.get(case_id)
        if case is None:
            return "Case not found.", None
        if case["review_status"] != ReviewStatus.PENDING.value:
            if case["review_status"] == ReviewStatus.IN_PROGRESS.value:
                return "⏳ Another moderator is handling this case right now.", None
            return f"This case is already closed ({case['review_status']}).", None
        bot_member = guild.me
        channel = await self._resolve_channel(case["channel_id"])
        perm_error = check_action_permissions(action, user, bot_member, channel)
        if perm_error:
            await self.ctx.audit.security_event(
                "action_permission_denied", severity="INFO", guild_id=guild.id, actor_id=user.id, target=case_id,
                case_id=case_id, action=action.value, reason=perm_error)
            return perm_error, None
        if action is ModerationAction.DELETE_MESSAGE and case.get("auto_deleted"):
            return "The message was already auto-deleted.", None
        if action in (ModerationAction.TIMEOUT_MEMBER, ModerationAction.BAN_MEMBER):
            target = await self._fetch_member(guild, case["user_id"])
            if target is None and action is ModerationAction.TIMEOUT_MEMBER:
                return "The user is no longer a member of the server; timeout is not possible.", None
            if target is not None:
                hierarchy_error = check_hierarchy(user, target, bot_member, settings)
                if hierarchy_error:
                    return f"⛔ {hierarchy_error}", None
        return None, case

    @staticmethod
    async def _fetch_member(guild: discord.Guild, user_id: int) -> discord.Member | None:
        member = guild.get_member(user_id)
        if member is not None:
            return member
        try:
            return await guild.fetch_member(user_id)
        except discord.NotFound:
            return None
        except discord.HTTPException:
            return None

    async def execute(self, interaction: discord.Interaction, case_id: str, action: ModerationAction, *,
                      reason: str | None, duration_minutes: int | None = None,
                      deactivate_hash: bool = False) -> str:
        error, case = await self.precheck(interaction, case_id, action)
        if error:
            return error
        assert case is not None and interaction.guild is not None
        moderator = interaction.user
        if not await self.ctx.cases.claim(case_id, moderator.id):
            return "⏳ This case was just taken by another moderator (or already closed)."

        guild = interaction.guild
        audit_reason = f"[IME Anti-Scam {case_id}] {reason or action.value} | by {moderator} ({moderator.id})"[:500]
        details: dict[str, Any] = {}
        discord_error: str | None = None
        try:
            if action is ModerationAction.DELETE_MESSAGE:
                details["message_deleted"] = await self._delete_message(case)
            elif action is ModerationAction.TIMEOUT_MEMBER:
                target = await self._fetch_member(guild, case["user_id"])
                if target is None:
                    raise LookupError("member left the server")
                minutes = duration_minutes or self.ctx.settings.timeout_default_minutes
                await target.timeout(timedelta(minutes=minutes), reason=audit_reason)
                details["duration_minutes"] = minutes
                details["message_deleted"] = await self._delete_message(case, best_effort=True)
            elif action is ModerationAction.BAN_MEMBER:
                await guild.ban(discord.Object(id=case["user_id"]), reason=audit_reason,
                                delete_message_seconds=self.ctx.settings.ban_delete_message_seconds)
                details["delete_message_seconds"] = self.ctx.settings.ban_delete_message_seconds
            elif action is ModerationAction.FALSE_POSITIVE and deactivate_hash and case.get("matched_hash_id"):
                removed = await self.ctx.hashes.remove(hash_ref=str(case["matched_hash_id"]),
                                                       removed_by=moderator.id, reason=reason,
                                                       false_positive_case=case_id)
                details["hash_deactivated"] = removed
            result = ActionResult.SUCCESS
        except (discord.HTTPException, LookupError) as exc:
            result = ActionResult.FAILED
            discord_error = f"{type(exc).__name__}: {str(exc)[:200]}"
            await self.ctx.audit.api("discord_action_failed", level="ERROR", case_id=case_id, action=action.value,
                                     http_status=getattr(exc, "status", None), error=discord_error)
        except Exception as exc:  # noqa: BLE001
            result = ActionResult.FAILED
            discord_error = f"{type(exc).__name__}"
            await self.ctx.audit.system("moderation_action_exception", level="ERROR", case_id=case_id,
                                        action=action.value, error=discord_error)

        await self.ctx.recorder.record(
            case_id=case_id, guild_id=guild.id, target_user_id=case["user_id"], message_id=case["message_id"],
            moderator_id=moderator.id, action=action, reason=reason, result=result, error=discord_error,
            details=details, resolve_status=RESOLVE_STATUS[action].value if result is ActionResult.SUCCESS else None,
        )
        if result is not ActionResult.SUCCESS:
            await self.ctx.cases.release(case_id, moderator.id)
            return f"❌ {action.value} failed: {discord_error}. The case is still pending."
        await self.ctx.alerts.refresh(case_id)
        return f"✅ {action.value} completed for `{case_id}`."

    async def _delete_message(self, case: dict[str, Any], *, best_effort: bool = False) -> bool:
        if case.get("auto_deleted"):
            return False
        channel = await self._resolve_channel(case["channel_id"])
        if channel is None or not hasattr(channel, "get_partial_message"):
            if best_effort:
                return False
            raise LookupError("channel not found")
        try:
            await channel.get_partial_message(case["message_id"]).delete()
            return True
        except discord.NotFound:
            return False  # already gone - not an error
        except discord.HTTPException:
            if best_effort:
                return False
            raise
