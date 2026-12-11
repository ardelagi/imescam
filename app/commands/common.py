"""Helpers shared by all /antiscam commands."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import discord

from app.core.enums import LogCategory
from app.moderation.permissions import is_admin, is_moderator

if TYPE_CHECKING:
    from app.bot import AntiScamBot
    from app.core.context import AppContext

MESSAGE_LINK = re.compile(r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/channels/(\d+)/(\d+)/(\d+)")


def ctx_of(interaction: discord.Interaction) -> AppContext:
    bot: AntiScamBot = interaction.client  # type: ignore[assignment]
    return bot.ctx


async def guard(interaction: discord.Interaction, *, admin: bool = False) -> bool:
    """Permission gate for every command. Denials are written to the security log."""
    ctx = ctx_of(interaction)
    settings = ctx.settings
    command = interaction.command.qualified_name if interaction.command else "unknown"
    allowed = (
        interaction.guild is not None
        and interaction.guild.id == settings.discord_guild_id
        and (is_admin(interaction.user, settings) if admin else is_moderator(interaction.user, settings))
    )
    if allowed:
        await ctx.audit.record(
            LogCategory.SECURITY, "command_used",
            level="DEBUG", persist=admin, guild_id=interaction.guild_id, actor_id=interaction.user.id,
            command=command,
        )
        return True
    await ctx.audit.security_event(
        "unauthorized_command", severity="WARNING", guild_id=interaction.guild_id, actor_id=interaction.user.id,
        target=command, required="admin" if admin else "moderator",
    )
    await reply(interaction, "⛔ You do not have permission to use this command.")
    return False


async def reply(interaction: discord.Interaction, content: str | None = None, *, embed: discord.Embed | None = None,
                embeds: list[discord.Embed] | None = None, file: discord.File | None = None) -> None:
    """Always-ephemeral response that works before or after defer()."""
    kwargs: dict[str, Any] = {"ephemeral": True, "allowed_mentions": discord.AllowedMentions.none()}
    if content is not None:
        kwargs["content"] = content[:2000]
    if embed is not None:
        kwargs["embed"] = embed
    if embeds:
        kwargs["embeds"] = embeds[:10]
    if file is not None:
        kwargs["file"] = file
    if interaction.response.is_done():
        await interaction.followup.send(**kwargs)
    else:
        await interaction.response.send_message(**kwargs)


def clip(value: Any, limit: int) -> str:
    text = discord.utils.escape_mentions(str(value if value is not None else "-"))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_snowflake(value: str) -> int | None:
    cleaned = value.strip().strip("<@#&!>")
    return int(cleaned) if cleaned.isdigit() and 15 <= len(cleaned) <= 21 else None


def lines_embed(title: str, lines: list[str], *, color: discord.Color | None = None,
                empty: str = "No entries.") -> discord.Embed:
    body = "\n".join(lines) if lines else empty
    if len(body) > 4000:
        body = body[:3990] + "\n…"
    return discord.Embed(title=title, description=body, color=color or discord.Color.blurple())
