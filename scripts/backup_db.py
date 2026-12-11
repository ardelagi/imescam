"""Consistent online backup of the SQLite database (safe while the bot is running).

    docker compose exec ime-anti-scam python scripts/backup_db.py
Writes data/backups/ime_anti_scam-YYYYmmdd-HHMMSS.db and keeps the newest 14.
"""

from __future__ import annotations

import sqlite3
import sys
from datetime import datetime
from pathlib import Path

KEEP = 14


def main() -> int:
    source = Path("data/ime_anti_scam.db")
    if not source.exists():
        print("database not found", file=sys.stderr)
        return 1
    target_dir = source.parent / "backups"
    target_dir.mkdir(exist_ok=True)
    target = target_dir / f"ime_anti_scam-{datetime.now():%Y%m%d-%H%M%S}.db"
    with sqlite3.connect(source) as src, sqlite3.connect(target) as dst:
        src.backup(dst)
    backups = sorted(target_dir.glob("ime_anti_scam-*.db"))
    for old in backups[:-KEEP]:
        old.unlink()
    print(f"backup written: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
