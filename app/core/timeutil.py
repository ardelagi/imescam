"""Time helpers. Storage is always UTC ISO-8601; display uses the app timezone."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

DEFAULT_TZ = ZoneInfo("Asia/Jakarta")


def utcnow() -> datetime:
    return datetime.now(UTC)


def utc_iso(dt: datetime | None = None) -> str:
    """Consistent, lexicographically sortable UTC timestamp for SQLite."""
    dt = dt or utcnow()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def utc_iso_ago(**delta: float) -> str:
    return utc_iso(utcnow() - timedelta(**delta))


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def to_local(dt: datetime | str | None, tz: ZoneInfo = DEFAULT_TZ) -> datetime | None:
    if isinstance(dt, str):
        dt = parse_iso(dt)
    if dt is None:
        return None
    return dt.astimezone(tz)


def format_local(dt: datetime | str | None, tz: ZoneInfo = DEFAULT_TZ) -> str:
    local = to_local(dt, tz)
    if local is None:
        return "-"
    return local.strftime("%Y-%m-%d %H:%M:%S %Z")


def local_day_stamp(tz: ZoneInfo = DEFAULT_TZ, dt: datetime | None = None) -> str:
    """YYYYMMDD in the app timezone, used for Case IDs."""
    return (dt or utcnow()).astimezone(tz).strftime("%Y%m%d")
