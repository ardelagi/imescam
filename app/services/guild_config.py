"""Per-guild runtime configuration stored in SQLite (overrides env defaults)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.config import Settings
from app.core.timeutil import utc_iso
from app.database.db import Database
from app.services.audit import AuditService

EDITABLE_FIELDS = ("alert_channel_id", "scan_enabled", "ai_enabled", "auto_delete_verified_hash",
                   "scan_edited_messages", "hash_match_threshold")


@dataclass(slots=True)
class EffectiveConfig:
    alert_channel_id: int
    scan_enabled: bool
    ai_enabled: bool
    auto_delete_verified_hash: bool
    scan_edited_messages: bool
    hash_match_threshold: int

    def as_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__slots__}  # type: ignore[attr-defined]


class GuildConfigService:
    def __init__(self, db: Database, settings: Settings, audit: AuditService) -> None:
        self.db = db
        self.settings = settings
        self.audit = audit
        self._cache: dict[int, EffectiveConfig] = {}

    async def get(self, guild_id: int) -> EffectiveConfig:
        cached = self._cache.get(guild_id)
        if cached is not None:
            return cached
        row = await self.db.fetchone("SELECT * FROM guild_config WHERE guild_id=?", (guild_id,))
        s = self.settings

        def pick(name: str, default: Any) -> Any:
            if row is None or row[name] is None:
                return default
            return row[name]

        cfg = EffectiveConfig(
            alert_channel_id=int(pick("alert_channel_id", s.alert_channel_id)),
            scan_enabled=bool(pick("scan_enabled", 1)),
            ai_enabled=bool(pick("ai_enabled", 1)),
            # Auto-delete can be turned OFF per guild but never ON in monitor mode.
            auto_delete_verified_hash=bool(pick("auto_delete_verified_hash", s.auto_delete_verified_hash))
            and s.moderation_mode == "hybrid",
            scan_edited_messages=bool(pick("scan_edited_messages", s.scan_edited_messages)),
            hash_match_threshold=int(pick("hash_match_threshold", s.hash_match_threshold)),
        )
        self._cache[guild_id] = cfg
        return cfg

    async def update(self, guild_id: int, actor_id: int, changes: dict[str, Any]) -> EffectiveConfig:
        changes = {k: v for k, v in changes.items() if k in EDITABLE_FIELDS and v is not None}
        if not changes:
            return await self.get(guild_id)
        before = (await self.get(guild_id)).as_dict()
        now = utc_iso()
        values = {k: int(v) if isinstance(v, bool) else v for k, v in changes.items()}
        columns = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)
        updates = ", ".join(f"{k}=excluded.{k}" for k in values)
        # Column names come from the EDITABLE_FIELDS whitelist above; values are bound parameters.
        await self.db.execute(
            f"INSERT INTO guild_config(guild_id, {columns}, updated_by, created_at, updated_at) "  # noqa: S608
            f"VALUES (?, {placeholders}, ?, ?, ?) ON CONFLICT(guild_id) DO UPDATE SET {updates}, "
            f"updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            (guild_id, *values.values(), actor_id, now, now),
        )
        self._cache.pop(guild_id, None)
        after = await self.get(guild_id)
        await self.audit.security_event(
            "configuration_change", severity="WARNING", guild_id=guild_id, actor_id=actor_id,
            target="guild_config", before={k: before[k] for k in changes},
            after={k: after.as_dict()[k] for k in changes},
        )
        return after
