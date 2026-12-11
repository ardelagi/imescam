"""Discord client: wiring, event handlers and background maintenance loops."""

from __future__ import annotations

import asyncio
import json
import time
import traceback
from pathlib import Path

import discord
from discord import app_commands
from discord.ext import commands

from app.ai.gemini_client import GeminiAnalyzer
from app.commands import build_antiscam_group
from app.config import Settings
from app.core.context import AppContext
from app.core.enums import LogCategory
from app.core.timeutil import utc_iso
from app.database.db import Database
from app.moderation.actions import ModerationExecutor
from app.moderation.alerts import AlertService
from app.moderation.recorder import ModerationRecorder
from app.moderation.views import CaseActionButton
from app.services.allowlist_service import AllowlistService
from app.services.audit import AuditService
from app.services.case_service import CaseService
from app.services.discord_adapter import snapshot_from_message
from app.services.guild_config import GuildConfigService
from app.services.hash_service import HashService
from app.services.metrics import Metrics
from app.services.retention import RetentionService
from app.services.scan_pipeline import ScanPipeline

METRICS_INTERVAL = 60
METRICS_PERSIST_EVERY = 5          # persist one snapshot every 5 minutes
RETENTION_INTERVAL = 6 * 3600
LOCK_SWEEP_INTERVAL = 300


def build_intents() -> discord.Intents:
    """Minimum intents: guilds, guild messages, message content (privileged) and moderation (audit log)."""
    intents = discord.Intents.none()
    intents.guilds = True
    intents.guild_messages = True
    intents.message_content = True
    intents.moderation = True  # audit-log events, used to log moderator role changes
    return intents


class AntiScamBot(commands.Bot):
    ctx: AppContext

    def __init__(self, settings: Settings, audit: AuditService) -> None:
        super().__init__(
            command_prefix=commands.when_mentioned,  # no text commands; slash only
            intents=build_intents(),
            help_command=None,
            allowed_mentions=discord.AllowedMentions.none(),
            max_messages=1000,
            chunk_guilds_at_startup=False,
        )
        self.settings = settings
        self.audit = audit
        self._tasks: list[asyncio.Task[None]] = []
        self._state_file = settings.database_path.parent / "runtime_state.json"
        self._heartbeat_file = settings.temp_dir / "heartbeat"
        self._closing = False

    # ------------------------------------------------------------------ setup
    async def setup_hook(self) -> None:
        s = self.settings
        await self._log_restart_state()
        db = Database(s.database_path)
        await db.connect()
        self.audit.attach_db(db)
        await self.audit.system("database_connected", path=str(s.database_path.name))

        metrics = Metrics()
        cases = CaseService(db, s.tz)
        hashes = HashService(db, self.audit)
        allowlist = AllowlistService(db, self.audit)
        guild_config = GuildConfigService(db, s, self.audit)
        recorder = ModerationRecorder(db, self.audit)
        retention = RetentionService(db, self.audit, s.log_dir)
        await hashes.load()
        await allowlist.load()
        released = await cases.release_stale_locks()

        ai: GeminiAnalyzer | None = None
        try:
            ai = GeminiAnalyzer(s, self.audit)
            await self.audit.system("gemini_initialized", provider="google-gemini", model=s.gemini_model,
                                    structured_output=s.gemini_structured_output)
        except Exception as exc:  # noqa: BLE001 - scanning continues, AI results become UNKNOWN
            await self.audit.system("gemini_init_failed", level="ERROR", error=type(exc).__name__)

        alerts = AlertService(self)
        executor = ModerationExecutor(self)
        pipeline = ScanPipeline(settings=s, db=db, audit=self.audit, metrics=metrics, hashes=hashes,
                                allowlist=allowlist, guild_config=guild_config, ai=ai, cases=cases,
                                recorder=recorder, on_case=alerts.on_case)
        self.ctx = AppContext(settings=s, db=db, audit=self.audit, metrics=metrics, cases=cases, hashes=hashes,
                              allowlist=allowlist, guild_config=guild_config, recorder=recorder,
                              retention=retention, ai=ai, pipeline=pipeline, alerts=alerts, executor=executor)
        await pipeline.start()

        self.add_dynamic_items(CaseActionButton)
        guild = discord.Object(id=s.discord_guild_id)
        self.tree.add_command(build_antiscam_group(), guild=guild)
        self.tree.on_error = self._on_app_command_error
        synced = await self.tree.sync(guild=guild)
        await self.audit.system("commands_synced", count=len(synced), guild_id=s.discord_guild_id,
                                stale_locks_released=released, verified_hashes=hashes.active_count)

        for coro in (self._heartbeat_loop(), self._metrics_loop(), self._retention_loop(), self._lock_sweep_loop()):
            self._tasks.append(asyncio.create_task(coro))
        self._write_state(clean=False)

    async def _log_restart_state(self) -> None:
        try:
            state = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            await self.audit.system("startup", first_start=True, config=self.settings.safe_summary())
            return
        await self.audit.system(
            "restart", level="INFO" if state.get("clean") else "WARNING",
            previous_shutdown_clean=bool(state.get("clean")), previous_stop=state.get("ts"),
            config=self.settings.safe_summary(),
        )

    def _write_state(self, *, clean: bool) -> None:
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            self._state_file.write_text(json.dumps({"clean": clean, "ts": utc_iso()}), encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------------ events
    async def on_ready(self) -> None:
        guild = self.get_guild(self.settings.discord_guild_id)
        await self.audit.system("discord_ready", bot_user_id=self.user.id if self.user else None,
                                guild_found=guild is not None, latency_ms=round(self.latency * 1000))
        if guild is not None:
            perms = guild.me.guild_permissions
            if perms.administrator:
                await self.audit.security_event(
                    "bot_has_administrator", severity="CRITICAL", guild_id=guild.id,
                    advice="Remove the Administrator permission; the bot only needs the documented permissions")
            missing = [p for p in ("view_channel", "read_message_history", "send_messages", "embed_links",
                                   "manage_messages", "moderate_members", "ban_members") if not getattr(perms, p)]
            if missing:
                await self.audit.system("missing_permissions", level="WARNING", missing=missing)

    async def on_resumed(self) -> None:
        await self.audit.system("discord_resumed")

    async def on_disconnect(self) -> None:
        if not self._closing:
            await self.audit.api("discord_gateway_disconnected", level="WARNING", service="discord_gateway")

    async def on_message(self, message: discord.Message) -> None:
        if message.guild is None or message.guild.id != self.settings.discord_guild_id:
            return
        if self.user is not None and message.author.id == self.user.id:
            return
        if message.type not in (discord.MessageType.default, discord.MessageType.reply):
            return
        if not message.content and not message.attachments and not message.embeds:
            return
        self.ctx.pipeline.submit(snapshot_from_message(message))

    async def on_raw_message_edit(self, payload: discord.RawMessageUpdateEvent) -> None:
        if payload.guild_id != self.settings.discord_guild_id:
            return
        cfg = await self.ctx.guild_config.get(payload.guild_id)
        if not cfg.scan_edited_messages or "content" not in payload.data:
            return
        message = payload.cached_message
        channel = self.get_channel(payload.channel_id)
        try:
            if channel is not None and hasattr(channel, "fetch_message"):
                message = await channel.fetch_message(payload.message_id)
        except discord.HTTPException:
            return
        if message is None or message.author.bot and not self.settings.scan_bot_messages:
            return
        self.ctx.pipeline.submit(snapshot_from_message(message, trigger="edit"))

    async def on_audit_log_entry_create(self, entry: discord.AuditLogEntry) -> None:
        """Security log: moderator roles granted/removed, or moderator roles edited."""
        if entry.guild.id != self.settings.discord_guild_id:
            return
        mod_roles = set(self.settings.moderator_role_ids) | set(self.settings.admin_role_ids)
        if entry.action is discord.AuditLogAction.member_role_update:
            before = {r.id for r in getattr(entry.before, "roles", []) or []}
            after = {r.id for r in getattr(entry.after, "roles", []) or []}
            added, removed = (after - before) & mod_roles, (before - after) & mod_roles
            if added or removed:
                await self.audit.security_event(
                    "moderator_role_change", severity="WARNING", guild_id=entry.guild.id,
                    actor_id=entry.user_id, target=str(getattr(entry.target, "id", entry.target)),
                    roles_added=sorted(added), roles_removed=sorted(removed))
        elif entry.action in (discord.AuditLogAction.role_update, discord.AuditLogAction.role_delete):
            if getattr(entry.target, "id", None) in mod_roles:
                await self.audit.security_event(
                    "moderator_role_modified", severity="WARNING", guild_id=entry.guild.id, actor_id=entry.user_id,
                    target=str(entry.target.id), action=entry.action.name)
        elif entry.action is discord.AuditLogAction.bot_add:
            await self.audit.security_event("bot_added_to_guild", severity="INFO", guild_id=entry.guild.id,
                                            actor_id=entry.user_id, target=str(getattr(entry.target, "id", "")))

    async def on_error(self, event_method: str, /, *args: object, **kwargs: object) -> None:
        await self.audit.system("unexpected_exception", level="ERROR", event=event_method,
                                traceback=traceback.format_exc(limit=8)[-2000:])

    async def _on_app_command_error(self, interaction: discord.Interaction,
                                    error: app_commands.AppCommandError) -> None:
        await self.audit.system("command_error", level="ERROR",
                                command=interaction.command.qualified_name if interaction.command else None,
                                error=type(getattr(error, "original", error)).__name__,
                                detail=str(getattr(error, "original", error))[:300])
        message = "Something went wrong while running this command. The error was logged."
        try:
            if interaction.response.is_done():
                await interaction.followup.send(message, ephemeral=True)
            else:
                await interaction.response.send_message(message, ephemeral=True)
        except discord.HTTPException:
            pass

    # ------------------------------------------------------------------ loops
    async def _heartbeat_loop(self) -> None:
        self.settings.temp_dir.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                if self.is_ready() and not self.is_closed() and await self.ctx.db.ping():
                    self._heartbeat_file.write_text(str(time.time()), encoding="utf-8")
            except OSError:
                pass
            await asyncio.sleep(self.settings.heartbeat_interval_seconds)

    async def _metrics_loop(self) -> None:
        tick = 0
        while True:
            await asyncio.sleep(METRICS_INTERVAL)
            tick += 1
            snap = self.ctx.metrics.snapshot(self.ctx.pipeline.queue.qsize())
            if self.ctx.ai is not None:
                ai = self.ctx.ai.status_summary()
                snap["gemini"] = {"available": not ai["circuit_open"], "last_latency_ms": ai["last_latency_ms"]}
            snap["discord_latency_ms"] = round(self.latency * 1000) if self.latency == self.latency else None
            await self.audit.record(LogCategory.PERFORMANCE, "performance_snapshot",
                                    persist=tick % METRICS_PERSIST_EVERY == 0, **snap)

    async def _retention_loop(self) -> None:
        await asyncio.sleep(120)
        while True:
            try:
                await self.ctx.retention.run()
            except Exception as exc:  # noqa: BLE001
                await self.audit.system("retention_failed", level="ERROR", error=type(exc).__name__)
            await asyncio.sleep(RETENTION_INTERVAL)

    async def _lock_sweep_loop(self) -> None:
        while True:
            await asyncio.sleep(LOCK_SWEEP_INTERVAL)
            released = await self.ctx.cases.release_stale_locks()
            if released:
                await self.audit.system("stale_case_locks_released", count=released)

    # ------------------------------------------------------------------ shutdown
    async def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        await self.audit.system("shutdown_started")
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        ctx = getattr(self, "ctx", None)
        if ctx is not None:
            await ctx.pipeline.stop()
        await super().close()
        if ctx is not None:
            await self.audit.system("shutdown_complete")
            await ctx.db.close()
        self._write_state(clean=True)
        try:
            Path(self._heartbeat_file).unlink(missing_ok=True)
        except OSError:
            pass
