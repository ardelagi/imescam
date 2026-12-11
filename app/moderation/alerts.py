"""Sends case reports to the moderator channel and keeps them in sync with case state."""

from __future__ import annotations

from typing import TYPE_CHECKING

import discord

from app.core.enums import ReviewStatus
from app.moderation.report import case_embed
from app.moderation.views import build_case_view

if TYPE_CHECKING:
    from app.bot import AntiScamBot
    from app.services.risk_engine import RiskAssessment
    from app.services.scan_pipeline import MessageSnapshot

_CLOSED = {ReviewStatus.RESOLVED.value, ReviewStatus.DISMISSED.value, ReviewStatus.FALSE_POSITIVE.value}


class AlertService:
    def __init__(self, bot: AntiScamBot) -> None:
        self.bot = bot

    async def _channel(self, channel_id: int) -> discord.abc.Messageable | None:
        channel = self.bot.get_channel(channel_id)
        if channel is None:
            try:
                channel = await self.bot.fetch_channel(channel_id)
            except discord.HTTPException:
                return None
        return channel if isinstance(channel, discord.abc.Messageable) else None

    async def on_case(self, case_id: str, snap: MessageSnapshot, assessment: RiskAssessment, created: bool) -> None:
        ctx = self.bot.ctx
        case = await ctx.cases.get(case_id)
        if case is None:
            return
        if not created:
            await self.refresh(case_id)
            return
        cfg = await ctx.guild_config.get(snap.guild_id)
        channel = await self._channel(cfg.alert_channel_id)
        if channel is None:
            await ctx.audit.system("alert_channel_unavailable", level="ERROR", case_id=case_id,
                                   channel_id=cfg.alert_channel_id)
            return
        content = f"Jump: {snap.jump_url}" if snap.jump_url and not case.get("auto_deleted") else None
        if assessment.priority.value == "HIGH":
            content = f"⚠️ **High priority** · {content or ''}".strip(" ·")
        try:
            message = await channel.send(
                content=content, embed=case_embed(case, ctx.settings.tz),
                view=build_case_view(case_id, resolved=False, auto_deleted=bool(case.get("auto_deleted"))),
                allowed_mentions=discord.AllowedMentions.none(),
            )
        except discord.HTTPException as exc:
            await ctx.audit.api("alert_send_failed", level="ERROR", case_id=case_id,
                                http_status=getattr(exc, "status", None), error=str(exc)[:200])
            return
        await ctx.cases.set_alert_message(case_id, message.channel.id, message.id)
        await ctx.cases.add_event(case_id, "REPORTED", None, {"alert_message_id": message.id})

    async def refresh(self, case_id: str) -> None:
        ctx = self.bot.ctx
        case = await ctx.cases.get(case_id)
        if case is None or not case.get("alert_message_id") or not case.get("alert_channel_id"):
            return
        channel = await self._channel(case["alert_channel_id"])
        if channel is None or not hasattr(channel, "get_partial_message"):
            return
        try:
            await channel.get_partial_message(case["alert_message_id"]).edit(
                embed=case_embed(case, ctx.settings.tz),
                view=build_case_view(case_id, resolved=case["review_status"] in _CLOSED,
                                     auto_deleted=bool(case.get("auto_deleted"))),
            )
        except discord.HTTPException as exc:
            await ctx.audit.api("alert_update_failed", level="WARNING", case_id=case_id,
                                http_status=getattr(exc, "status", None))
