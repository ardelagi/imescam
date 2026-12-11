"""/antiscam config | allow | deny (administrative)"""

from __future__ import annotations

import discord
from discord import app_commands

from app.commands.common import clip, ctx_of, guard, reply
from app.core.enums import AllowEntryType
from app.services.allowlist_service import AllowlistError

ENTRY_CHOICES = [app_commands.Choice(name=t.value, value=t.value) for t in AllowEntryType]


def register(root: app_commands.Group) -> None:
    @root.command(name="config", description="View or change runtime configuration (admin)")
    @app_commands.describe(
        alert_channel="Channel for moderator reports",
        scan_enabled="Enable/disable message scanning",
        ai_enabled="Enable/disable Gemini analysis",
        auto_delete_verified_hash="Allow auto-delete of verified scam hashes (hybrid mode only)",
        scan_edited_messages="Re-scan edited messages",
        hash_match_threshold="Max pHash distance for a verified match (0-16, default 4)",
    )
    async def config(
        interaction: discord.Interaction,
        alert_channel: discord.TextChannel | None = None,
        scan_enabled: bool | None = None,
        ai_enabled: bool | None = None,
        auto_delete_verified_hash: bool | None = None,
        scan_edited_messages: bool | None = None,
        hash_match_threshold: app_commands.Range[int, 0, 16] | None = None,
    ) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        changes = {
            "alert_channel_id": alert_channel.id if alert_channel else None,
            "scan_enabled": scan_enabled, "ai_enabled": ai_enabled,
            "auto_delete_verified_hash": auto_delete_verified_hash,
            "scan_edited_messages": scan_edited_messages, "hash_match_threshold": hash_match_threshold,
        }
        changed = {k: v for k, v in changes.items() if v is not None}
        if auto_delete_verified_hash and ctx.settings.moderation_mode != "hybrid":
            await reply(interaction, "Auto-delete cannot be enabled while MODERATION_MODE is not `hybrid`.")
            return
        cfg = await ctx.guild_config.update(interaction.guild_id or 0, interaction.user.id, changed)
        embed = discord.Embed(title="⚙️ Configuration" + (" updated" if changed else ""),
                              color=discord.Color.orange() if changed else discord.Color.blurple())
        for key, value in cfg.as_dict().items():
            shown = f"<#{value}>" if key == "alert_channel_id" else f"`{value}`"
            embed.add_field(name=key + (" ✏️" if key in changed else ""), value=shown)
        env = ctx.settings.safe_summary()
        embed.add_field(name="Environment (read-only)", value="\n".join(
            f"{k}: `{v}`" for k, v in env.items() if k in (
                "moderation_mode", "ai_auto_moderation", "gemini_model", "review_confidence_min",
                "review_confidence_high", "max_attachment_size_mb", "max_urls_per_message", "timezone")),
            inline=False)
        entries = await ctx.allowlist.list_entries(interaction.guild_id or 0)
        if entries:
            embed.add_field(name=f"Allow/deny list ({len(entries)})", value=clip("\n".join(
                f"{e['list_type']} {e['entry_type']}: `{e['value']}`" for e in entries[:20]), 1000), inline=False)
        await reply(interaction, embed=embed)

    @root.command(name="allow", description="Allowlist a user, role, channel or domain (admin)")
    @app_commands.describe(entry_type="What to allowlist", value="ID, mention or domain", note="Why (audit)")
    @app_commands.choices(entry_type=ENTRY_CHOICES)
    async def allow(interaction: discord.Interaction, entry_type: app_commands.Choice[str], value: str,
                    note: str | None = None) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        try:
            created = await ctx.allowlist.allow(interaction.guild_id or 0, AllowEntryType(entry_type.value), value,
                                                interaction.user.id, (note or "")[:200] or None)
        except AllowlistError as exc:
            await reply(interaction, f"❌ {exc}")
            return
        await reply(interaction, f"✅ {entry_type.value} `{clip(value, 80)}` "
                                 f"{'added to the allowlist' if created else 'was already allowlisted'}.")

    @root.command(name="deny", description="Revoke an allowlist entry; domains are also added to the deny list (admin)")
    @app_commands.describe(entry_type="What to revoke/deny", value="ID, mention or domain", note="Why (audit)")
    @app_commands.choices(entry_type=ENTRY_CHOICES)
    async def deny(interaction: discord.Interaction, entry_type: app_commands.Choice[str], value: str,
                   note: str | None = None) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        try:
            result = await ctx.allowlist.deny(interaction.guild_id or 0, AllowEntryType(entry_type.value), value,
                                              interaction.user.id, (note or "")[:200] or None)
        except AllowlistError as exc:
            await reply(interaction, f"❌ {exc}")
            return
        parts = []
        if result["removed_allow"]:
            parts.append("removed from the allowlist")
        if result["added_deny"]:
            parts.append("added to the deny list (strong scam signal)")
        await reply(interaction, f"✅ {entry_type.value} `{clip(value, 80)}`: "
                                 + (", ".join(parts) if parts else "no change"))
