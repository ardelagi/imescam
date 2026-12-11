"""/antiscam audit view | search | export (admin).

Discord does not allow a subcommand group to also be an invokable command, so
"/antiscam audit" is implemented as "/antiscam audit view".
"""

from __future__ import annotations

import csv
import io

import discord
from discord import app_commands

from app.commands.common import clip, ctx_of, guard, lines_embed, reply
from app.core.enums import LogCategory
from app.core.timeutil import format_local, utc_iso_ago
from app.database.db import loads
from app.services.case_service import is_valid_case_id

CATEGORY_CHOICES = [app_commands.Choice(name=c.value, value=c.value) for c in LogCategory]
EXPORT_MAX_ROWS = 20000


def _fmt(row, tz) -> str:  # noqa: ANN001
    who = f" actor <@{row['actor_id']}>" if row["actor_id"] else ""
    target = f" user <@{row['user_id']}>" if row["user_id"] else ""
    case = f" `{row['case_id']}`" if row["case_id"] else ""
    return f"`{format_local(row['created_at'], tz)}` [{row['category']}/{row['level']}] **{clip(row['event'], 40)}**" \
           f"{case}{who}{target}"


def register(root: app_commands.Group) -> None:
    group = app_commands.Group(name="audit", description="Audit trail (admin)", parent=root)

    @group.command(name="view", description="Most recent audit entries")
    @app_commands.choices(category=CATEGORY_CHOICES)
    async def view(interaction: discord.Interaction, category: app_commands.Choice[str] | None = None,
                   limit: app_commands.Range[int, 1, 30] = 15) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        if category:
            rows = await ctx.db.fetchall("SELECT * FROM audit_logs WHERE category=? ORDER BY id DESC LIMIT ?",
                                         (category.value, limit))
        else:
            rows = await ctx.db.fetchall("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
        await reply(interaction, embed=lines_embed("🧾 Audit log", [_fmt(r, ctx.settings.tz) for r in rows]))

    @group.command(name="search", description="Search the audit trail")
    @app_commands.describe(category="Log category", user="Target user", actor="Moderator/actor",
                           case_id="Case ID", event="Event name contains", days="Look-back days (1-365)")
    @app_commands.choices(category=CATEGORY_CHOICES)
    async def search(interaction: discord.Interaction, category: app_commands.Choice[str] | None = None,
                     user: discord.User | None = None, actor: discord.User | None = None,
                     case_id: str | None = None, event: str | None = None,
                     days: app_commands.Range[int, 1, 365] = 30) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        clauses, params = ["created_at >= ?"], [utc_iso_ago(days=days)]
        if category:
            clauses.append("category = ?")
            params.append(category.value)
        if user:
            clauses.append("user_id = ?")
            params.append(user.id)
        if actor:
            clauses.append("actor_id = ?")
            params.append(actor.id)
        if case_id:
            if not is_valid_case_id(case_id.strip().upper()):
                await reply(interaction, "Invalid Case ID.")
                return
            clauses.append("case_id = ?")
            params.append(case_id.strip().upper())
        if event:
            clauses.append("event LIKE ? ESCAPE '\\'")
            escaped = event[:50].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.append(f"%{escaped}%")
        # Only fixed clause strings are joined; every value is a bound parameter.
        rows = await ctx.db.fetchall(
            f"SELECT * FROM audit_logs WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT 25",  # noqa: S608
            params)
        await reply(interaction, embed=lines_embed(f"🔎 Audit search ({len(rows)} shown)",
                                                   [_fmt(r, ctx.settings.tz) for r in rows]))

    @group.command(name="export", description="Export audit entries as CSV")
    @app_commands.describe(category="Log category (all if empty)", days="Look-back days (1-365)")
    @app_commands.choices(category=CATEGORY_CHOICES)
    async def export(interaction: discord.Interaction, category: app_commands.Choice[str] | None = None,
                     days: app_commands.Range[int, 1, 365] = 30) -> None:
        if not await guard(interaction, admin=True):
            return
        ctx = ctx_of(interaction)
        await interaction.response.defer(ephemeral=True, thinking=True)
        params: list = [utc_iso_ago(days=days)]
        sql = "SELECT * FROM audit_logs WHERE created_at >= ?"
        if category:
            sql += " AND category = ?"
            params.append(category.value)
        rows = await ctx.db.fetchall(sql + " ORDER BY id LIMIT ?", (*params, EXPORT_MAX_ROWS))
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "created_at_utc", "created_at_local", "category", "level", "event", "case_id",
                         "guild_id", "user_id", "actor_id", "message_id", "data"])
        for r in rows:
            data = loads(r["data_json"], {})
            writer.writerow([r["id"], r["created_at"], format_local(r["created_at"], ctx.settings.tz), r["category"],
                             r["level"], _csv_safe(r["event"]), r["case_id"], r["guild_id"], r["user_id"],
                             r["actor_id"], r["message_id"], _csv_safe(str(data))])
        await ctx.audit.security_event("audit_export", severity="WARNING", guild_id=interaction.guild_id,
                                       actor_id=interaction.user.id, target=category.value if category else "all",
                                       days=days, rows=len(rows))
        name = f"ime-audit-{category.value if category else 'all'}-{days}d.csv"
        await reply(interaction, f"📦 {len(rows)} row(s) exported"
                                 + (f" (capped at {EXPORT_MAX_ROWS})" if len(rows) >= EXPORT_MAX_ROWS else ""),
                    file=discord.File(io.BytesIO(buffer.getvalue().encode("utf-8")), filename=name))


def _csv_safe(value: str) -> str:
    """Neutralize spreadsheet formula injection."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value
