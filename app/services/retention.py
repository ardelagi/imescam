"""Retention policy enforcement for SQLite rows and rotated log files."""

from __future__ import annotations

import time
from pathlib import Path

from app.core.enums import LogCategory
from app.core.timeutil import utc_iso_ago
from app.database.db import Database
from app.services.audit import AuditService

RETENTION_DAYS: dict[LogCategory, int] = {
    LogCategory.SYSTEM: 30,
    LogCategory.DETECTION: 90,
    LogCategory.AI: 30,
    LogCategory.MODERATION: 365,
    LogCategory.SECURITY: 180,
    LogCategory.API: 30,
    LogCategory.PERFORMANCE: 14,
    # HASH: kept while the hash exists (history is never purged automatically)
}
CASE_RETENTION_DAYS = 365          # cases carry moderation history
CONTENT_EXCERPT_DAYS = 30          # message excerpts are wiped early (privacy)
SCAN_RESULT_DAYS = 90


class RetentionService:
    def __init__(self, db: Database, audit: AuditService, log_dir: Path) -> None:
        self.db = db
        self.audit = audit
        self.log_dir = log_dir

    async def run(self) -> dict[str, int]:
        removed: dict[str, int] = {}
        for category, days in RETENTION_DAYS.items():
            removed[f"audit_{category.value}"] = await self.db.execute(
                "DELETE FROM audit_logs WHERE category=? AND created_at < ?", (category.value, utc_iso_ago(days=days)))
        removed["security_events"] = await self.db.execute(
            "DELETE FROM security_events WHERE created_at < ?", (utc_iso_ago(days=RETENTION_DAYS[LogCategory.SECURITY]),))
        removed["moderation_actions"] = await self.db.execute(
            "DELETE FROM moderation_actions WHERE created_at < ?",
            (utc_iso_ago(days=RETENTION_DAYS[LogCategory.MODERATION]),))
        removed["scan_results"] = await self.db.execute(
            "DELETE FROM scan_results WHERE created_at < ?", (utc_iso_ago(days=SCAN_RESULT_DAYS),))
        removed["excerpts_wiped"] = await self.db.execute(
            "UPDATE security_cases SET content_excerpt=NULL WHERE content_excerpt IS NOT NULL AND created_at < ?",
            (utc_iso_ago(days=CONTENT_EXCERPT_DAYS),))
        # Closed cases without moderation actions expire with detection retention; others after a year.
        removed["cases_detection"] = await self.db.execute(
            "DELETE FROM security_cases WHERE review_status NOT IN ('PENDING','IN_PROGRESS') AND created_at < ? "
            "AND NOT EXISTS (SELECT 1 FROM moderation_actions m WHERE m.case_id = security_cases.case_id)",
            (utc_iso_ago(days=RETENTION_DAYS[LogCategory.DETECTION]),))
        removed["cases_moderated"] = await self.db.execute(
            "DELETE FROM security_cases WHERE review_status NOT IN ('PENDING','IN_PROGRESS') AND created_at < ?",
            (utc_iso_ago(days=CASE_RETENTION_DAYS),))
        removed["case_counters"] = await self.db.execute(
            "DELETE FROM case_counters WHERE day < strftime('%Y%m%d', 'now', '-30 days')")
        removed["log_files"] = self._cleanup_files()
        await self.audit.system("retention_cleanup", **{k: v for k, v in removed.items() if v})
        return removed

    def _cleanup_files(self) -> int:
        """Delete *rotated* backups older than their category retention. Active files are untouched."""
        count = 0
        now = time.time()
        for category, days in RETENTION_DAYS.items():
            for backup in self.log_dir.glob(f"{category.value}.log.*"):
                try:
                    if backup.is_file() and not backup.is_symlink() and now - backup.stat().st_mtime > days * 86400:
                        backup.unlink()
                        count += 1
                except OSError:
                    continue
        return count
