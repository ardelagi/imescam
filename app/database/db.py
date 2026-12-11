"""Async SQLite access layer.

* One shared aiosqlite connection in autocommit mode.
* All writes are serialized through an asyncio lock.
* ``transaction()`` gives ``BEGIN IMMEDIATE`` / COMMIT / ROLLBACK semantics.
* Every query uses parameter binding - never string formatting of values.
* Versioned SQL migrations in ``app/database/migrations/NNNN_name.sql``.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import aiosqlite

from app.core.timeutil import utc_iso

MIGRATIONS_DIR = Path(__file__).with_name("migrations")


class DatabaseError(RuntimeError):
    pass


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))


def loads(value: str | None, default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()
        self._tx_owner: asyncio.Task[Any] | None = None

    # ------------------------------------------------------------------ lifecycle
    async def connect(self) -> None:
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.path, isolation_level=None)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA foreign_keys = ON")
        await self._conn.execute("PRAGMA busy_timeout = 5000")
        if self.path != ":memory:":
            await self._conn.execute("PRAGMA journal_mode = WAL")
        await self._conn.execute("PRAGMA synchronous = NORMAL")
        await self.migrate()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise DatabaseError("database is not connected")
        return self._conn

    async def ping(self) -> bool:
        try:
            await self.fetchval("SELECT 1")
            return True
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------ migrations
    async def migrate(self) -> list[int]:
        await self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        rows = await self.fetchall("SELECT version FROM schema_migrations")
        applied = {row["version"] for row in rows}
        newly_applied: list[int] = []
        for file in sorted(MIGRATIONS_DIR.glob("*.sql")):
            version = int(file.name.split("_", 1)[0])
            if version in applied:
                continue
            sql = file.read_text(encoding="utf-8")
            async with self._write_lock:
                try:
                    await self.conn.execute("BEGIN IMMEDIATE")
                    for statement in _split_sql(sql):
                        await self.conn.execute(statement)
                    await self.conn.execute(
                        "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                        (version, file.name, utc_iso()),
                    )
                    await self.conn.execute("COMMIT")
                except Exception:
                    await self.conn.execute("ROLLBACK")
                    raise
            newly_applied.append(version)
        return newly_applied

    # ------------------------------------------------------------------ queries
    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Exclusive write transaction. Nested use from the same task is not allowed."""
        current = asyncio.current_task()
        if self._tx_owner is not None and self._tx_owner is current:
            raise DatabaseError("nested transactions are not supported")
        async with self._write_lock:
            self._tx_owner = current
            await self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                await self.conn.execute("ROLLBACK")
                raise
            else:
                await self.conn.execute("COMMIT")
            finally:
                self._tx_owner = None

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Single write statement (autocommit). Returns affected row count."""
        async with self._write_lock:
            cursor = await self.conn.execute(sql, tuple(params))
            count = cursor.rowcount
            await cursor.close()
            return count

    async def insert(self, sql: str, params: Sequence[Any] = ()) -> int:
        async with self._write_lock:
            cursor = await self.conn.execute(sql, tuple(params))
            row_id = cursor.lastrowid or 0
            await cursor.close()
            return row_id

    async def executemany(self, sql: str, params: Iterable[Sequence[Any]]) -> None:
        async with self._write_lock:
            await self.conn.execute("BEGIN IMMEDIATE")
            try:
                await self.conn.executemany(sql, [tuple(p) for p in params])
            except BaseException:
                await self.conn.execute("ROLLBACK")
                raise
            await self.conn.execute("COMMIT")

    async def fetchone(self, sql: str, params: Sequence[Any] = ()) -> aiosqlite.Row | None:
        cursor = await self.conn.execute(sql, tuple(params))
        row = await cursor.fetchone()
        await cursor.close()
        return row

    async def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[aiosqlite.Row]:
        cursor = await self.conn.execute(sql, tuple(params))
        rows = await cursor.fetchall()
        await cursor.close()
        return list(rows)

    async def fetchval(self, sql: str, params: Sequence[Any] = ()) -> Any:
        row = await self.fetchone(sql, params)
        return None if row is None else row[0]


def _split_sql(script: str) -> list[str]:
    """Split a migration file into statements (no semicolons inside strings in our migrations)."""
    statements: list[str] = []
    for chunk in script.split(";"):
        lines = [ln for ln in chunk.splitlines() if not ln.strip().startswith("--")]
        stmt = "\n".join(lines).strip()
        if stmt:
            statements.append(stmt)
    return statements
