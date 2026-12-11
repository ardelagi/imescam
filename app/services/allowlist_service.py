"""Allowlist (user / role / channel / domain) and domain deny list, cached in memory."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from app.core.enums import AllowEntryType, ListType
from app.core.timeutil import utc_iso
from app.database.db import Database
from app.services.audit import AuditService

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class AllowlistError(ValueError):
    pass


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"^[a-z]+://", "", value).split("/")[0].split("?")[0].split(":")[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    if not _DOMAIN_RE.match(value):
        raise AllowlistError("invalid domain")
    return value


@dataclass(slots=True)
class _GuildLists:
    users: set[int] = field(default_factory=set)
    roles: set[int] = field(default_factory=set)
    channels: set[int] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    deny_domains: set[str] = field(default_factory=set)


class AllowlistService:
    def __init__(self, db: Database, audit: AuditService) -> None:
        self.db = db
        self.audit = audit
        self._lists: dict[int, _GuildLists] = defaultdict(_GuildLists)

    async def load(self) -> None:
        rows = await self.db.fetchall("SELECT guild_id, entry_type, value, list_type FROM allowlist")
        lists: dict[int, _GuildLists] = defaultdict(_GuildLists)
        for r in rows:
            gl = lists[r["guild_id"]]
            etype, value, ltype = r["entry_type"], r["value"], r["list_type"]
            if ltype == ListType.DENY.value:
                if etype == AllowEntryType.DOMAIN.value:
                    gl.deny_domains.add(value)
                continue
            if etype == AllowEntryType.USER.value:
                gl.users.add(int(value))
            elif etype == AllowEntryType.ROLE.value:
                gl.roles.add(int(value))
            elif etype == AllowEntryType.CHANNEL.value:
                gl.channels.add(int(value))
            elif etype == AllowEntryType.DOMAIN.value:
                gl.domains.add(value)
        self._lists = lists

    # --------------------------------------------------------------- checks
    def is_exempt(self, guild_id: int, user_id: int, role_ids: list[int], channel_ids: list[int]) -> str | None:
        """Return the exemption reason or None. ``channel_ids`` includes thread parent / category."""
        gl = self._lists.get(guild_id)
        if gl is None:
            return None
        if user_id in gl.users:
            return "user_allowlisted"
        if gl.roles.intersection(role_ids):
            return "role_allowlisted"
        if gl.channels.intersection(c for c in channel_ids if c):
            return "channel_allowlisted"
        return None

    def domains(self, guild_id: int) -> tuple[set[str], set[str]]:
        gl = self._lists.get(guild_id) or _GuildLists()
        return set(gl.domains), set(gl.deny_domains)

    # --------------------------------------------------------------- mutations
    def _normalize(self, entry_type: AllowEntryType, value: str) -> str:
        if entry_type is AllowEntryType.DOMAIN:
            return normalize_domain(value)
        cleaned = value.strip().strip("<@#&!>")
        if not cleaned.isdigit():
            raise AllowlistError("expected a numeric Discord ID")
        return cleaned

    async def allow(self, guild_id: int, entry_type: AllowEntryType, value: str, actor_id: int,
                    note: str | None = None) -> bool:
        value = self._normalize(entry_type, value)
        async with self.db.transaction() as conn:
            await conn.execute("DELETE FROM allowlist WHERE guild_id=? AND entry_type=? AND value=? AND list_type='deny'",
                               (guild_id, entry_type.value, value))
            cursor = await conn.execute(
                "INSERT OR IGNORE INTO allowlist(guild_id, entry_type, value, list_type, note, added_by, created_at) "
                "VALUES (?,?,?,?,?,?,?)", (guild_id, entry_type.value, value, ListType.ALLOW.value, note, actor_id,
                                           utc_iso()))
            created = cursor.rowcount == 1
            await cursor.close()
        await self.load()
        await self.audit.security_event("allowlist_change", severity="INFO", guild_id=guild_id, actor_id=actor_id,
                                        target=f"{entry_type.value}:{value}", change="allow", created=created,
                                        note=note)
        return created

    async def deny(self, guild_id: int, entry_type: AllowEntryType, value: str, actor_id: int,
                   note: str | None = None) -> dict[str, bool]:
        """Revoke an allow entry; for domains also add to the deny list."""
        value = self._normalize(entry_type, value)
        denied = False
        async with self.db.transaction() as conn:
            cursor = await conn.execute(
                "DELETE FROM allowlist WHERE guild_id=? AND entry_type=? AND value=? AND list_type='allow'",
                (guild_id, entry_type.value, value))
            removed = cursor.rowcount > 0
            await cursor.close()
            if entry_type is AllowEntryType.DOMAIN:
                cursor = await conn.execute(
                    "INSERT OR IGNORE INTO allowlist(guild_id, entry_type, value, list_type, note, added_by, "
                    "created_at) VALUES (?,?,?,?,?,?,?)",
                    (guild_id, entry_type.value, value, ListType.DENY.value, note, actor_id, utc_iso()))
                denied = cursor.rowcount == 1
                await cursor.close()
        await self.load()
        await self.audit.security_event("allowlist_change", severity="INFO", guild_id=guild_id, actor_id=actor_id,
                                        target=f"{entry_type.value}:{value}", change="deny", removed_allow=removed,
                                        added_deny=denied, note=note)
        return {"removed_allow": removed, "added_deny": denied}

    async def list_entries(self, guild_id: int) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT entry_type, value, list_type, note, added_by, created_at FROM allowlist WHERE guild_id=? "
            "ORDER BY list_type, entry_type, value", (guild_id,))
        return [dict(r) for r in rows]
