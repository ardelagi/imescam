"""/antiscam status | scan | review | stats | case"""

from __future__ import annotations

import discord
from discord import app_commands

from app.commands.common import MESSAGE_LINK, clip, ctx_of, guard, lines_embed, parse_snowflake, reply
from app.core.timeutil import format_local, utc_iso_ago
from app.moderation.permissions import is_admin
from app.moderation.report import case_embed, history_embed
from app.services.case_service import is_valid_case_id
from app.services.discord_adapter import snapshot_from_message


def register(root: app_commands.Group) -> None:
    @root.command(name="status", description="Bot health: Discord, database, Gemini, queue")
    async def status(interaction: discord.Interaction) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        db_ok = await ctx.db.ping()
        ai = ctx.ai.status_summary() if ctx.ai else {"model": "disabled"}
        cfg = await ctx.guild_config.get(interaction.guild_id or 0)
        embed = discord.Embed(title="🛡️ IME Anti-Scam status", color=discord.Color.green() if db_ok else
                              discord.Color.red())
        embed.add_field(name="Discord", value=f"Latency {interaction.client.latency * 1000:.0f} ms")
        embed.add_field(name="Database", value="✅ OK" if db_ok else "❌ unavailable")
        embed.add_field(name="Gemini", value=(
            f"Model `{clip(ai.get('model'), 60)}`\n"
            f"{'⛔ circuit open: ' + str(ai.get('circuit_reason')) if ai.get('circuit_open') else '✅ available'}\n"
            f"Requests {ai.get('requests', 0)} · OK {ai.get('ok', 0)} · failed {ai.get('failed', 0)} · "
            f"cache hits {ai.get('cache_hits', 0)}"), inline=False)
        embed.add_field(name="Moderation mode", value=(
            f"`{ctx.settings.moderation_mode}` · hash auto-delete "
            f"{'ON' if cfg.auto_delete_verified_hash else 'OFF'} · AI auto-moderation **OFF (enforced)**"),
            inline=False)
        embed.add_field(name="Scanning", value=(
            f"{'enabled' if cfg.scan_enabled else 'DISABLED'} · AI {'on' if cfg.ai_enabled else 'off'} · "
            f"queue {ctx.pipeline.queue.qsize()}/{ctx.settings.scan_queue_max} · "
            f"verified hashes {ctx.hashes.active_count}"), inline=False)
        totals = ctx.metrics.counters
        embed.add_field(name="Since start", value=(
            f"scanned {totals['messages_scanned']} · cases {totals['cases_created']} · "
            f"auto-deleted {totals['auto_deleted']} · errors {totals['scan_errors']}"), inline=False)
        await reply(interaction, embed=embed)

    @root.command(name="scan", description="Manually scan a message (link or ID in this channel)")
    @app_commands.describe(message="Message link, or message ID from the current channel")
    async def scan(interaction: discord.Interaction, message: str) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        await interaction.response.defer(ephemeral=True, thinking=True)
        channel_id: int | None = interaction.channel_id
        message_id: int | None
        if m := MESSAGE_LINK.search(message):
            if int(m.group(1)) != ctx.settings.discord_guild_id:
                await reply(interaction, "That message belongs to another server.")
                return
            channel_id, message_id = int(m.group(2)), int(m.group(3))
        else:
            message_id = parse_snowflake(message)
        if message_id is None or channel_id is None:
            await reply(interaction, "Provide a valid message link or ID.")
            return
        channel = interaction.client.get_channel(channel_id)
        if channel is None:
            try:
                channel = await interaction.client.fetch_channel(channel_id)
            except discord.HTTPException:
                channel = None
        if channel is None or not hasattr(channel, "fetch_message"):
            await reply(interaction, "Channel not found or not accessible.")
            return
        try:
            target = await channel.fetch_message(message_id)
        except discord.HTTPException:
            await reply(interaction, "Message not found or not accessible.")
            return
        snap = snapshot_from_message(target, trigger="manual")
        outcome = await ctx.pipeline.process(snap)
        a = outcome.assessment
        lines = [f"**Result:** {outcome.status}" + (f" ({outcome.skipped_reason})" if outcome.skipped_reason else "")]
        if a is not None:
            lines.append(f"**Risk:** {a.risk_level.value} · score {a.score:.2f} · category {a.category.value}")
            lines.append(f"**AI:** {outcome.ai_status}" + (f" · confidence {a.confidence:.2f}"
                                                            if a.confidence is not None else ""))
            lines.extend(f"• `{s.code}` {clip(s.detail, 90)}" for s in a.signals[:8])
        if outcome.case_id:
            lines.append(f"**Case:** `{outcome.case_id}` ({'new' if outcome.case_created else 'existing'})")
        lines.append(f"Duration {outcome.duration_ms:.0f} ms · manual scans never auto-delete")
        await reply(interaction, embed=lines_embed("🔍 Manual scan", lines))

    @root.command(name="review", description="List cases waiting for moderator review")
    async def review(interaction: discord.Interaction) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        cases = await ctx.cases.list_pending(interaction.guild_id or 0, limit=15)
        tz = ctx.settings.tz
        lines = []
        for c in cases:
            link = (f"https://discord.com/channels/{c['guild_id']}/{c['alert_channel_id']}/{c['alert_message_id']}"
                    if c.get("alert_message_id") else None)
            lines.append(f"**{c['priority']}** `{c['case_id']}` {c['result_status']} · {c['category']} · "
                         f"<@{c['user_id']}> · {format_local(c['created_at'], tz)}"
                         + (f" · [report]({link})" if link else "")
                         + (" · 🔵 in progress" if c["review_status"] == "IN_PROGRESS" else ""))
        await reply(interaction, embed=lines_embed(f"📋 Pending review ({len(cases)})", lines,
                                                   empty="Nothing waiting for review. 🎉"))

    @root.command(name="stats", description="Detection and moderation statistics")
    @app_commands.describe(days="Look-back window in days (1-90)")
    async def stats(interaction: discord.Interaction, days: app_commands.Range[int, 1, 90] = 7) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        since = utc_iso_ago(days=days)
        gid = interaction.guild_id
        scans = await ctx.db.fetchall(
            "SELECT status, COUNT(*) n FROM scan_results WHERE guild_id=? AND created_at>=? GROUP BY status",
            (gid, since))
        cats = await ctx.db.fetchall(
            "SELECT category, COUNT(*) n FROM security_cases WHERE guild_id=? AND created_at>=? "
            "GROUP BY category ORDER BY n DESC LIMIT 8", (gid, since))
        reviews = await ctx.db.fetchall(
            "SELECT review_status, COUNT(*) n FROM security_cases WHERE guild_id=? AND created_at>=? "
            "GROUP BY review_status", (gid, since))
        actions = await ctx.db.fetchall(
            "SELECT action, result, COUNT(*) n FROM moderation_actions WHERE guild_id=? AND created_at>=? "
            "GROUP BY action, result", (gid, since))
        embed = discord.Embed(title=f"📊 Stats - last {days} day(s)", color=discord.Color.blurple())
        embed.add_field(name="Scans", value="\n".join(f"{r['status']}: {r['n']}" for r in scans) or "-")
        embed.add_field(name="Case review", value="\n".join(f"{r['review_status']}: {r['n']}" for r in reviews) or "-")
        embed.add_field(name="Top categories", value="\n".join(f"{r['category']}: {r['n']}" for r in cats) or "-")
        embed.add_field(name="Moderation actions",
                        value="\n".join(f"{r['action']} ({r['result']}): {r['n']}" for r in actions) or "-",
                        inline=False)
        await reply(interaction, embed=embed)

    @root.command(name="case", description="Show the full history of a security case")
    @app_commands.describe(case_id="Case ID, e.g. IME-20261210-000001")
    async def case(interaction: discord.Interaction, case_id: str) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        case_id = case_id.strip().upper()
        if not is_valid_case_id(case_id):
            await reply(interaction, "Invalid Case ID format. Expected `IME-YYYYMMDD-NNNNNN`.")
            return
        data = await ctx.cases.get(case_id)
        if data is None or data["guild_id"] != interaction.guild_id:
            await reply(interaction, "Case not found.")
            return
        admin = is_admin(interaction.user, ctx.settings)
        history = await ctx.cases.history(case_id)
        await reply(interaction, embeds=[
            case_embed(data, ctx.settings.tz),
            history_embed(data, history, ctx.settings.tz, include_security=admin),
        ])
