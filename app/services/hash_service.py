"""Verified scam image hashes. Only moderator-verified hashes enter the auto-delete list."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import imagehash

from app.core.enums import Category
from app.core.models import HashMatch, ImageHashes
from app.core.timeutil import utc_iso
from app.database.db import Database
from app.scanners.image_scanner import is_valid_hash_hex
from app.services.audit import AuditService

ALGORITHMS = ("phash", "dhash")


class HashError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class _CachedHash:
    hash_id: int
    algorithm: str
    value: str
    parsed: imagehash.ImageHash
    category: str


class HashService:
    def __init__(self, db: Database, audit: AuditService) -> None:
        self.db = db
        self.audit = audit
        self._cache: list[_CachedHash] = []

    async def load(self) -> int:
        rows = await self.db.fetchall(
            "SELECT id, algorithm, hash_value, category FROM verified_hashes WHERE active = 1")
        self._cache = [_CachedHash(r["id"], r["algorithm"], r["hash_value"],
                                   imagehash.hex_to_hash(r["hash_value"]), r["category"]) for r in rows]
        return len(self._cache)

    @property
    def active_count(self) -> int:
        return len(self._cache)

    def match(self, hashes: ImageHashes, threshold: int, image_index: int = 0) -> HashMatch | None:
        """Best match. pHash uses ``threshold``; dHash needs a stricter distance (threshold // 2)."""
        if not self._cache:
            return None
        candidates = {"phash": imagehash.hex_to_hash(hashes.phash), "dhash": imagehash.hex_to_hash(hashes.dhash)}
        best: HashMatch | None = None
        for entry in self._cache:
            limit = threshold if entry.algorithm == "phash" else max(threshold // 2, 0)
            distance = candidates[entry.algorithm] - entry.parsed
            if distance <= limit and (best is None or distance < best.distance):
                best = HashMatch(entry.hash_id, entry.algorithm, entry.value, int(distance), entry.category,
                                 image_index)
        return best

    async def add(self, *, hash_value: str, algorithm: str, category: str, verified_by: int,
                  source_message_id: int | None = None, source_case_id: str | None = None,
                  note: str | None = None) -> tuple[int, bool]:
        """Add or re-activate a hash. Returns (hash_id, created)."""
        hash_value = hash_value.strip().lower()
        if algorithm not in ALGORITHMS:
            raise HashError("algorithm must be phash or dhash")
        if not is_valid_hash_hex(hash_value):
            raise HashError("hash must be a 16-character hex string (64-bit perceptual hash)")
        try:
            Category(category)
        except ValueError as exc:
            raise HashError("unknown category") from exc
        now = utc_iso()
        async with self.db.transaction() as conn:
            cursor = await conn.execute(
                "SELECT id, active FROM verified_hashes WHERE algorithm=? AND hash_value=?",
                (algorithm, hash_value))
            row = await cursor.fetchone()
            await cursor.close()
            if row is not None:
                if row["active"]:
                    return row["id"], False
                await conn.execute(
                    "UPDATE verified_hashes SET active=1, removed_at=NULL, removed_by=NULL, category=?, "
                    "verified_by=?, note=? WHERE id=?", (category, verified_by, note, row["id"]))
                hash_id, action, created = row["id"], "REACTIVATE", False
            else:
                cursor = await conn.execute(
                    "INSERT INTO verified_hashes(hash_value, algorithm, category, source_message_id, "
                    "source_case_id, note, verified_by, added_at, active) VALUES (?,?,?,?,?,?,?,?,1)",
                    (hash_value, algorithm, category, source_message_id, source_case_id, note, verified_by, now))
                hash_id, action, created = cursor.lastrowid, "ADD", True
                await cursor.close()
            await conn.execute(
                "INSERT INTO hash_history(hash_id, action, actor_id, case_id, reason, created_at) "
                "VALUES (?,?,?,?,?,?)", (hash_id, action, verified_by, source_case_id, note, now))
        await self.load()
        await self.audit.hash("hash_" + action.lower(), hash_id=hash_id, hash_value=hash_value,
                              hash_algorithm=algorithm, category=category, source_message_id=source_message_id,
                              verified_by=verified_by, added_ts=now, active=True, case_id=source_case_id,
                              actor_id=verified_by)
        await self.audit.security_event("hash_database_change", severity="INFO", actor_id=verified_by,
                                        target=f"{algorithm}:{hash_value}", case_id=source_case_id,
                                        change=action)
        return hash_id, created

    async def remove(self, *, hash_ref: str, removed_by: int, reason: str | None = None,
                     false_positive_case: str | None = None) -> int | None:
        """Deactivate by numeric ID or hash value. History is kept."""
        hash_ref = hash_ref.strip().lower()
        if hash_ref.isdigit():
            row = await self.db.fetchone("SELECT id, hash_value, algorithm FROM verified_hashes WHERE id=? "
                                         "AND active=1", (int(hash_ref),))
        elif is_valid_hash_hex(hash_ref):
            row = await self.db.fetchone("SELECT id, hash_value, algorithm FROM verified_hashes "
                                         "WHERE hash_value=? AND active=1", (hash_ref,))
        else:
            raise HashError("provide a hash ID or a 16-character hex hash")
        if row is None:
            return None
        now = utc_iso()
        action = "DEACTIVATE_FALSE_POSITIVE" if false_positive_case else "REMOVE"
        async with self.db.transaction() as conn:
            await conn.execute("UPDATE verified_hashes SET active=0, removed_at=?, removed_by=? WHERE id=?",
                               (now, removed_by, row["id"]))
            await conn.execute(
                "INSERT INTO hash_history(hash_id, action, actor_id, case_id, reason, created_at) "
                "VALUES (?,?,?,?,?,?)", (row["id"], action, removed_by, false_positive_case, reason, now))
        await self.load()
        await self.audit.hash("hash_" + action.lower(), hash_id=row["id"], hash_value=row["hash_value"],
                              hash_algorithm=row["algorithm"], removed_ts=now, active=False, reason=reason,
                              actor_id=removed_by, case_id=false_positive_case)
        await self.audit.security_event("hash_database_change", severity="INFO", actor_id=removed_by,
                                        target=f"{row['algorithm']}:{row['hash_value']}",
                                        case_id=false_positive_case, change=action)
        return int(row["id"])

    async def record_match(self, hash_id: int, case_id: str) -> None:
        await self.db.insert(
            "INSERT INTO hash_history(hash_id, action, actor_id, case_id, reason, created_at) VALUES (?,?,?,?,?,?)",
            (hash_id, "MATCH", None, case_id, None, utc_iso()))

    async def list(self, *, active_only: bool = True, limit: int = 25, offset: int = 0) -> list[dict[str, Any]]:
        where = "WHERE active = 1" if active_only else ""
        rows = await self.db.fetchall(
            f"SELECT id, hash_value, algorithm, category, verified_by, added_at, removed_at, active, "  # noqa: S608
            f"source_case_id FROM verified_hashes {where} ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
        return [dict(r) for r in rows]

    async def history(self, hash_id: int) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT action, actor_id, case_id, reason, created_at FROM hash_history WHERE hash_id=? ORDER BY id",
            (hash_id,))
        return [dict(r) for r in rows]
