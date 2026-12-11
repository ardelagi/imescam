"""Service container attached to the bot instance (``bot.ctx``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.ai.gemini_client import GeminiAnalyzer
    from app.config import Settings
    from app.database.db import Database
    from app.moderation.actions import ModerationExecutor
    from app.moderation.alerts import AlertService
    from app.moderation.recorder import ModerationRecorder
    from app.services.allowlist_service import AllowlistService
    from app.services.audit import AuditService
    from app.services.case_service import CaseService
    from app.services.guild_config import GuildConfigService
    from app.services.hash_service import HashService
    from app.services.metrics import Metrics
    from app.services.retention import RetentionService
    from app.services.scan_pipeline import ScanPipeline


@dataclass(slots=True)
class AppContext:
    settings: Settings
    db: Database
    audit: AuditService
    metrics: Metrics
    cases: CaseService
    hashes: HashService
    allowlist: AllowlistService
    guild_config: GuildConfigService
    recorder: ModerationRecorder
    retention: RetentionService
    ai: GeminiAnalyzer | None
    pipeline: ScanPipeline
    alerts: AlertService
    executor: ModerationExecutor
