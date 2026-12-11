"""/antiscam hash add | remove | list - moderator verification of scam images."""

from __future__ import annotations

import discord
from discord import app_commands

from app.commands.common import clip, ctx_of, guard, lines_embed, reply
from app.core.enums import Category
from app.core.timeutil import format_local
from app.services.case_service import is_valid_case_id
from app.services.hash_service import HashError

CATEGORY_CHOICES = [app_commands.Choice(name=c.value, value=c.value) for c in Category if c is not Category.NONE][:25]
ALGO_CHOICES = [app_commands.Choice(name="phash (recommended)", value="phash"),
                app_commands.Choice(name="dhash", value="dhash")]


def register(root: app_commands.Group) -> None:
    group = app_commands.Group(name="hash", description="Verified scam image hashes", parent=root)

    @group.command(name="add", description="Verify scam image hash(es) from a case or a raw hash")
    @app_commands.describe(case_id="Take the image hashes from this case", hash_value="16-char hex hash",
                           algorithm="Hash algorithm (for hash_value)", category="Scam category",
                           note="Verification note (audit)")
    @app_commands.choices(category=CATEGORY_CHOICES, algorithm=ALGO_CHOICES)
    async def add(interaction: discord.Interaction, case_id: str | None = None, hash_value: str | None = None,
                  algorithm: app_commands.Choice[str] | None = None,
                  category: app_commands.Choice[str] | None = None, note: str | None = None) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        cat = category.value if category else Category.KNOWN_SCAM_IMAGE.value
        note = (note or "")[:200] or None
        targets: list[tuple[str, str, int | None, str | None]] = []
        if case_id:
            case_id = case_id.strip().upper()
            case = await ctx.cases.get(case_id) if is_valid_case_id(case_id) else None
            if case is None or case["guild_id"] != interaction.guild_id:
                await reply(interaction, "Case not found.")
                return
            for att in case.get("attachments", []):
                if att.get("phash"):
                    targets.append((att["phash"], "phash", case["message_id"], case_id))
            if not targets:
                await reply(interaction, "That case has no hashed images.")
                return
        elif hash_value:
            targets.append((hash_value, algorithm.value if algorithm else "phash", None, None))
        else:
            await reply(interaction, "Provide either `case_id` or `hash_value`.")
            return
        results = []
        for value, algo, msg_id, src_case in targets:
            try:
                hash_id, created = await ctx.hashes.add(hash_value=value, algorithm=algo, category=cat,
                                                        verified_by=interaction.user.id, source_message_id=msg_id,
                                                        source_case_id=src_case, note=note)
                results.append(f"#{hash_id} `{value}` ({algo}) - {'added' if created else 'already active'}")
            except HashError as exc:
                results.append(f"`{clip(value, 20)}` - ❌ {exc}")
        if case_id:
            await ctx.cases.add_event(case_id, "HASH_VERIFIED", interaction.user.id, {"results": results})
        await reply(interaction, embed=lines_embed("🧬 Verified hashes", results + [
            "", "Matching images will now be auto-deleted when hybrid auto-delete is enabled."]))

    @group.command(name="remove", description="Deactivate a verified hash (history is kept)")
    @app_commands.describe(hash_ref="Hash ID or 16-char hex hash", reason="Why (audit)")
    async def remove(interaction: discord.Interaction, hash_ref: str, reason: str | None = None) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        try:
            removed = await ctx.hashes.remove(hash_ref=hash_ref, removed_by=interaction.user.id,
                                              reason=(reason or "")[:200] or None)
        except HashError as exc:
            await reply(interaction, f"❌ {exc}")
            return
        await reply(interaction, f"✅ Hash #{removed} deactivated." if removed else "No active hash matched.")

    @group.command(name="list", description="List verified hashes")
    @app_commands.describe(include_inactive="Also show removed hashes", page="Page number")
    async def list_(interaction: discord.Interaction, include_inactive: bool = False,
                    page: app_commands.Range[int, 1, 1000] = 1) -> None:
        if not await guard(interaction):
            return
        ctx = ctx_of(interaction)
        rows = await ctx.hashes.list(active_only=not include_inactive, limit=20, offset=(page - 1) * 20)
        tz = ctx.settings.tz
        lines = [f"{'🟢' if r['active'] else '⚫'} #{r['id']} `{r['hash_value']}` {r['algorithm']} · {r['category']} · "
                 f"by <@{r['verified_by']}> · {format_local(r['added_at'], tz)}"
                 + (f" · removed {format_local(r['removed_at'], tz)}" if r.get("removed_at") else "")
                 for r in rows]
        await reply(interaction, embed=lines_embed(f"🧬 Verified hashes (page {page}, {ctx.hashes.active_count} active)",
                                                   lines))
