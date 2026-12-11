"""Discord embeds for moderator reports and case views."""

from __future__ import annotations

from typing import Any
from zoneinfo import ZoneInfo

import discord

from app.core.timeutil import format_local

_COLORS = {
    "CRITICAL": discord.Color.from_rgb(170, 0, 0),
    "HIGH": discord.Color.red(),
    "MEDIUM": discord.Color.orange(),
    "LOW": discord.Color.gold(),
    "NONE": discord.Color.light_grey(),
}
_REVIEW_LABEL = {
    "PENDING": "🟡 Pending review",
    "IN_PROGRESS": "🔵 Being handled",
    "RESOLVED": "✅ Resolved",
    "DISMISSED": "⚪ Dismissed",
    "FALSE_POSITIVE": "🟢 False positive",
}


def _clip(value: str | None, limit: int) -> str:
    if not value:
        return "-"
    value = discord.utils.escape_mentions(value)
    return value if len(value) <= limit else value[: limit - 1] + "…"


def case_embed(case: dict[str, Any], tz: ZoneInfo, *, include_excerpt: bool = True) -> discord.Embed:
    review = case.get("review_status", "PENDING")
    status_line = _REVIEW_LABEL.get(review, review)
    if case.get("auto_deleted"):
        status_line += " · 🗑️ auto-deleted (verified hash)"
    title_status = "PENDING_REVIEW" if review in ("PENDING", "IN_PROGRESS") else case.get("result_status")
    embed = discord.Embed(
        title=f"🛡️ {case['case_id']} · {case.get('result_status')} · {case.get('category')}",
        description=f"**Review status:** {status_line}\n**Result:** {title_status}",
        color=_COLORS.get(case.get("risk_level", "NONE"), discord.Color.light_grey()),
    )
    embed.add_field(name="User", value=f"<@{case['user_id']}>\n`{case['user_id']}`\n{_clip(case.get('username'), 40)}")
    embed.add_field(name="Location",
                    value=f"Guild `{case['guild_id']}`\nChannel <#{case['channel_id']}> `{case['channel_id']}`\n"
                          f"Message `{case['message_id']}`")
    confidence = case.get("confidence")
    embed.add_field(
        name="Risk",
        value=f"Level **{case.get('risk_level')}**\nScore {case.get('risk_score', 0):.2f}\n"
              f"Confidence {confidence:.2f}" if confidence is not None else
              f"Level **{case.get('risk_level')}**\nScore {case.get('risk_score', 0):.2f}\nConfidence n/a",
    )
    signals = [s for s in case.get("signals", []) if s.get("code") not in ("roleplay_context",)]
    signal_lines = [f"• `{s.get('code')}` {_clip(s.get('detail'), 90)}" for s in signals[:8]]
    embed.add_field(name="Detection signals", value="\n".join(signal_lines) or "-", inline=False)
    ai_line = case.get("ai_summary") or (f"AI status: {case.get('ai_status')}" if case.get("ai_status") else "Not used")
    embed.add_field(name="AI summary (advisory only)", value=_clip(ai_line, 700), inline=False)
    if include_excerpt and case.get("content_excerpt"):
        embed.add_field(name="Message excerpt", value=f"```{_clip(case['content_excerpt'], 400).replace('`', 'ˋ')}```",
                        inline=False)
    if case.get("urls"):
        embed.add_field(name="URLs (defanged)", value=_clip("\n".join(case["urls"][:5]), 500), inline=False)
    if case.get("resolved_action"):
        embed.add_field(
            name="Resolution",
            value=f"{case['resolved_action']} by <@{case.get('resolved_by')}>\n"
                  f"Reason: {_clip(case.get('resolution_reason'), 200)}\n{format_local(case.get('resolved_at'), tz)}",
            inline=False,
        )
    embed.add_field(name="Priority", value=case.get("priority", "-"))
    embed.add_field(name="Detected", value=format_local(case.get("created_at"), tz))
    embed.set_footer(text="IME Anti-Scam · AI never acts on its own - every AI-based action needs a moderator")
    return embed


def history_embed(case: dict[str, Any], history: dict[str, list[dict[str, Any]]], tz: ZoneInfo,
                  *, include_security: bool) -> discord.Embed:
    embed = discord.Embed(title=f"📜 History {case['case_id']}", color=discord.Color.blurple())
    lines = [f"`{format_local(e['created_at'], tz)}` **{e['event_type']}**"
             + (f" by <@{e['actor_id']}>" if e.get("actor_id") else "") for e in history["events"][-15:]]
    embed.add_field(name="Case events", value=_clip("\n".join(lines), 1000) or "-", inline=False)
    actions = [f"`{format_local(a['created_at'], tz)}` {a['action']} → **{a['result']}** by "
               f"{('<@' + str(a['moderator_id']) + '>') if a.get('moderator_id') else 'SYSTEM'}"
               + (f" · {_clip(a.get('error'), 80)}" if a.get("error") else "") for a in history["actions"][-10:]]
    embed.add_field(name="Moderation actions", value=_clip("\n".join(actions), 1000) or "-", inline=False)
    audits = [f"`{format_local(a['created_at'], tz)}` [{a['category']}] {a['event']}" for a in history["audit"][-12:]]
    embed.add_field(name="Linked logs", value=_clip("\n".join(audits), 1000) or "-", inline=False)
    if include_security:
        sec = [f"`{format_local(s['created_at'], tz)}` {s['event_type']} ({s['severity']})"
               for s in history["security"][-8:]]
        embed.add_field(name="Security events", value=_clip("\n".join(sec), 1000) or "-", inline=False)
    return embed
