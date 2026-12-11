"""Slash command tree: /antiscam ..."""

from __future__ import annotations

import discord
from discord import app_commands

from app.commands import audit_cmds, config_cmds, core_cmds, hash_cmds, logs_cmds


def build_antiscam_group() -> app_commands.Group:
    root = app_commands.Group(
        name="antiscam",
        description="IME Anti-Scam security moderation",
        guild_only=True,
        # Hidden from regular members by default; every command still re-checks roles itself.
        default_permissions=discord.Permissions(manage_messages=True),
    )
    core_cmds.register(root)
    config_cmds.register(root)
    hash_cmds.register(root)
    audit_cmds.register(root)
    logs_cmds.register(root)
    return root
