"""/antiscam logs recent | user | message | moderator | errors | stats"""

from __future__ import annotations

import discord
from discord import app_commands

from app.commands.common import clip, ctx_of, guard, lines_embed, parse_snowflake, reply
from app.core.timeutil import format_local, utc_iso_ago
from app.database.db import loads


def register(root: app_commands.Group) -> None:
    group = app_commands.Group(name="logs", description="Detection and moderation logs", parent=root)

    @group.command(name="recent", description="Most recent detections")
    async def recent(interaction: discord.Interaction, limit: app_commands.Range[int, 1, 25] = 15) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        rows = await ctx.db.fetchall(
            "SELECT case_id, result_status, category, risk_level, user_id, review_status, created_at "
            "FROM security_cases WHERE guild_id=? ORDER BY created_at DESC LIMIT ?", (interaction.guild_id, limit))
        tz = ctx.settings.tz
        await reply(interaction, embed=lines_embed("🕒 Recent detections", [
            f"`{r['case_id']}` {r['result_status']} · {r['category']} · {r['risk_level']} · <@{r['user_id']}> · "
            f"{r['review_status']} · {format_local(r['created_at'], tz)}" for r in rows]))

    @group.command(name="user", description="Detections and actions for a user")
    async def user(interaction: discord.Interaction, member: discord.User) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        gid, tz = interaction.guild_id, ctx.settings.tz
        cases = await ctx.db.fetchall(
            "SELECT case_id, result_status, category, review_status, created_at FROM security_cases "
            "WHERE guild_id=? AND user_id=? ORDER BY created_at DESC LIMIT 15", (gid, member.id))
        actions = await ctx.db.fetchall(
            "SELECT action, result, moderator_id, created_at FROM moderation_actions WHERE guild_id=? AND "
            "target_user_id=? ORDER BY id DESC LIMIT 10", (gid, member.id))
        scans = await ctx.db.fetchone(
            "SELECT COUNT(*) total, SUM(status != 'SAFE') flagged FROM scan_results WHERE guild_id=? AND user_id=?",
            (gid, member.id))
        lines = [f"Scans: {scans['total'] or 0} · non-safe: {scans['flagged'] or 0}", "", "**Cases**"]
        lines += [f"`{c['case_id']}` {c['result_status']} · {c['category']} · {c['review_status']} · "
                  f"{format_local(c['created_at'], tz)}" for c in cases] or ["-"]
        lines += ["", "**Moderation actions**"]
        lines += [f"{a['action']} ({a['result']}) by {('<@' + str(a['moderator_id']) + '>') if a['moderator_id'] else 'SYSTEM'}"
                  f" · {format_local(a['created_at'], tz)}" for a in actions] or ["-"]
        await reply(interaction, embed=lines_embed(f"👤 Logs for {clip(member, 40)} ({member.id})", lines))

    @group.command(name="message", description="Scan results and case for a message ID")
    async def message(interaction: discord.Interaction, message_id: str) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        mid = parse_snowflake(message_id)
        if mid is None:
            await reply(interaction, "Invalid message ID.")
            return
        tz = ctx.settings.tz
        scans = await ctx.db.fetchall(
            "SELECT trigger, status, risk_level, risk_score, ai_status, case_id, duration_ms, created_at "
            "FROM scan_results WHERE guild_id=? AND message_id=? ORDER BY id", (interaction.guild_id, mid))
        lines = [f"{format_local(s['created_at'], tz)} · {s['trigger']} · {s['status']} · {s['risk_level']} "
                 f"({s['risk_score']:.2f}) · AI {s['ai_status']} · {s['duration_ms']:.0f} ms"
                 + (f" · `{s['case_id']}`" if s["case_id"] else "") for s in scans]
        await reply(interaction, embed=lines_embed(f"✉️ Message {mid}", lines,
                                                   empty="No scan stored for this message."))

    @group.command(name="moderator", description="Actions taken by a moderator")
    async def moderator(interaction: discord.Interaction, member: discord.User,
                        days: app_commands.Range[int, 1, 365] = 30) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        rows = await ctx.db.fetchall(
            "SELECT case_id, action, result, reason, target_user_id, created_at FROM moderation_actions "
            "WHERE guild_id=? AND moderator_id=? AND created_at>=? ORDER BY id DESC LIMIT 20",
            (interaction.guild_id, member.id, utc_iso_ago(days=days)))
        tz = ctx.settings.tz
        await reply(interaction, embed=lines_embed(f"🛠️ Actions by {clip(member, 40)} ({days}d)", [
            f"`{r['case_id'] or '-'}` {r['action']} ({r['result']}) → <@{r['target_user_id']}> · "
            f"{clip(r['reason'], 60)} · {format_local(r['created_at'], tz)}" for r in rows]))

    @group.command(name="errors", description="Recent warnings and errors (system, API, AI)")
    async def errors(interaction: discord.Interaction, hours: app_commands.Range[int, 1, 720] = 24) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        rows = await ctx.db.fetchall(
            "SELECT category, level, event, case_id, data_json, created_at FROM audit_logs "
            "WHERE level IN ('WARNING','ERROR','CRITICAL') AND created_at >= ? ORDER BY id DESC LIMIT 25",
            (utc_iso_ago(hours=hours),))
        tz = ctx.settings.tz
        lines = []
        for r in rows:
            data = loads(r["data_json"], {})
            detail = data.get("error") or data.get("error_code") or data.get("status") or ""
            lines.append(f"`{format_local(r['created_at'], tz)}` [{r['category']}/{r['level']}] {r['event']} "
                         f"{clip(detail, 60)}" + (f" `{r['case_id']}`" if r["case_id"] else ""))
        await reply(interaction, embed=lines_embed(f"⚠️ Errors - last {hours}h", lines, empty="No errors. ✅"))

    @group.command(name="stats", description="Log volume per category and level")
    async def stats(interaction: discord.Interaction, days: app_commands.Range[int, 1, 365] = 7) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        rows = await ctx.db.fetchall(
            "SELECT category, level, COUNT(*) n FROM audit_logs WHERE created_at >= ? GROUP BY category, level "
            "ORDER BY category, level", (utc_iso_ago(days=days),))
        durations = {k: v.summary() for k, v in ctx.metrics.timers.items()}
        lines = [f"{r['category']} / {r['level']}: {r['n']}" for r in rows]
        lines += ["", "**Scan durations (recent)**"]
        lines += [f"{k}: avg {v['avg_ms']} ms · p95 {v['p95_ms']} ms" for k, v in durations.items() if v["avg_ms"]]
        await reply(interaction, embed=lines_embed(f"📈 Log stats - last {days}d", lines))
