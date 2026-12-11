"""Role, permission and hierarchy checks shared by commands and buttons."""

from __future__ import annotations

import discord

from app.config import Settings
from app.core.enums import ModerationAction


def is_moderator(member: discord.abc.User | None, settings: Settings) -> bool:
    if not isinstance(member, discord.Member):
        return False
    if member.guild.owner_id == member.id:
        return True
    role_ids = {r.id for r in member.roles}
    return bool(role_ids.intersection(settings.moderator_role_ids))


def is_admin(member: discord.abc.User | None, settings: Settings) -> bool:
    """Admins: guild owner, Manage Server permission, or ADMIN_ROLE_IDS (must also be moderators)."""
    if not isinstance(member, discord.Member):
        return False
    if member.guild.owner_id == member.id:
        return True
    role_ids = {r.id for r in member.roles}
    if settings.admin_role_ids and role_ids.intersection(settings.admin_role_ids):
        return True
    return is_moderator(member, settings) and member.guild_permissions.manage_guild


REQUIRED_PERMISSION: dict[ModerationAction, str | None] = {
    ModerationAction.DELETE_MESSAGE: "manage_messages",
    ModerationAction.TIMEOUT_MEMBER: "moderate_members",
    ModerationAction.BAN_MEMBER: "ban_members",
    ModerationAction.FALSE_POSITIVE: None,
    ModerationAction.DISMISS_REPORT: None,
}


def check_action_permissions(
    action: ModerationAction,
    moderator: discord.Member,
    bot_member: discord.Member,
    channel: discord.abc.GuildChannel | discord.Thread | None,
) -> str | None:
    """Return an error message, or None when both moderator and bot hold the Discord permission."""
    perm = REQUIRED_PERMISSION.get(action)
    if perm is None:
        return None
    if perm == "manage_messages" and channel is not None:
        mod_perms = channel.permissions_for(moderator)
        bot_perms = channel.permissions_for(bot_member)
    else:
        mod_perms = moderator.guild_permissions
        bot_perms = bot_member.guild_permissions
    if not getattr(mod_perms, perm, False):
        return f"You need the **{perm.replace('_', ' ').title()}** permission for this action."
    if not getattr(bot_perms, perm, False):
        return f"The bot is missing the **{perm.replace('_', ' ').title()}** permission."
    return None


def check_hierarchy(
    moderator: discord.Member,
    target: discord.Member,
    bot_member: discord.Member,
    settings: Settings,
) -> str | None:
    guild = moderator.guild
    if target.id == guild.owner_id:
        return "The target is the server owner."
    if target.id == moderator.id:
        return "You cannot act on yourself."
    if target.id == bot_member.id:
        return "The target is this bot."
    if is_moderator(target, settings) or target.guild_permissions.administrator:
        return "The target is a moderator/administrator - handle this manually."
    if moderator.id != guild.owner_id and target.top_role >= moderator.top_role:
        return "The target's highest role is equal to or above yours."
    if target.top_role >= bot_member.top_role:
        return "The target's highest role is equal to or above the bot's role."
    return None
