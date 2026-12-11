"""Scan pipeline: queue -> allowlist -> text/URL -> images/hash -> AI -> risk -> case -> report.

Discord objects are converted into a ``MessageSnapshot`` first so the pipeline
is testable and never holds onto more Discord state than needed.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime

from app.ai.gemini_client import GeminiAnalyzer
from app.ai.schemas import AIResult
from app.config import Settings
from app.core.enums import ActionResult, AIRequestStatus, ModerationAction, ResultStatus
from app.core.models import HashMatch, ProcessedImage, SpamResult
from app.core.timeutil import utc_iso, utcnow
from app.database.db import Database
from app.moderation.recorder import ModerationRecorder
from app.scanners.image_scanner import ImageScanner, looks_like_image
from app.scanners.spam_tracker import SpamTracker, content_fingerprint
from app.scanners.text_scanner import TextScanner
from app.scanners.url_scanner import UrlScanner
from app.services.allowlist_service import AllowlistService
from app.services.audit import AuditService
from app.services.case_service import CaseDraft, CaseService
from app.services.guild_config import GuildConfigService
from app.services.hash_service import HashService
from app.services.metrics import Metrics
from app.services.risk_engine import RiskAssessment, RiskEngine, RiskInput

EXCERPT_CHARS = 500
DOWNLOAD_TIMEOUT = 20.0


@dataclass(slots=True)
class AttachmentRef:
    attachment_id: int
    filename: str
    size: int
    content_type: str | None
    reader: Callable[[], Awaitable[bytes]]


@dataclass(slots=True)
class MessageSnapshot:
    guild_id: int
    channel_id: int
    message_id: int
    author_id: int
    author_name: str
    author_is_bot: bool
    content: str
    channel_name: str | None = None
    parent_channel_ids: list[int] = field(default_factory=list)
    author_role_ids: list[int] = field(default_factory=list)
    account_created_at: datetime | None = None
    mention_everyone: bool = False
    embed_urls: list[str] = field(default_factory=list)
    attachments: list[AttachmentRef] = field(default_factory=list)
    jump_url: str | None = None
    trigger: str = "create"  # create | edit | manual
    delete: Callable[[], Awaitable[None]] | None = None

    @property
    def revision(self) -> str:
        blob = self.content + "|" + ",".join(f"{a.attachment_id}:{a.size}" for a in self.attachments)
        blob += "|" + ",".join(self.embed_urls)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]


@dataclass(slots=True)
class ScanOutcome:
    status: str
    assessment: RiskAssessment | None = None
    case_id: str | None = None
    case_created: bool = False
    auto_deleted: bool = False
    skipped_reason: str | None = None
    ai_status: str | None = None
    duration_ms: float = 0.0


CaseCallback = Callable[[str, MessageSnapshot, RiskAssessment, bool], Awaitable[None]]


class ScanPipeline:
    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        audit: AuditService,
        metrics: Metrics,
        hashes: HashService,
        allowlist: AllowlistService,
        guild_config: GuildConfigService,
        ai: GeminiAnalyzer | None,
        cases: CaseService,
        recorder: ModerationRecorder,
        on_case: CaseCallback | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.audit = audit
        self.metrics = metrics
        self.hashes = hashes
        self.allowlist = allowlist
        self.guild_config = guild_config
        self.ai = ai
        self.cases = cases
        self.recorder = recorder
        self.on_case = on_case
        self.text_scanner = TextScanner(settings.max_message_chars)
        self.url_scanner = UrlScanner(settings.max_urls_per_message)
        self.image_scanner = ImageScanner(settings.max_attachment_bytes, settings.max_image_pixels,
                                          settings.gemini_image_max_side)
        self.spam = SpamTracker(settings.spam_window_seconds, settings.spam_repeat_threshold)
        self.risk = RiskEngine(settings.review_confidence_min, settings.review_confidence_high,
                               settings.review_local_min_score, settings.auto_delete_enabled)
        self.queue: asyncio.Queue[MessageSnapshot] = asyncio.Queue(maxsize=settings.scan_queue_max)
        self._recent: OrderedDict[str, float] = OrderedDict()
        self._workers: list[asyncio.Task[None]] = []
        self._image_sem = asyncio.Semaphore(2)

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        for index in range(self.settings.scan_workers):
            self._workers.append(asyncio.create_task(self._worker(index), name=f"scan-worker-{index}"))

    async def stop(self, drain_timeout: float = 10.0) -> None:
        try:
            await asyncio.wait_for(self.queue.join(), timeout=drain_timeout)
        except asyncio.TimeoutError:
            pass
        for task in self._workers:
            task.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    def submit(self, snapshot: MessageSnapshot) -> bool:
        """Enqueue for background scanning. Returns False when skipped (duplicate/overflow)."""
        self.metrics.incr("messages_seen")
        key = f"{snapshot.message_id}:{snapshot.revision}"
        if key in self._recent:
            self.metrics.incr("duplicates_skipped")
            return False
        self._remember(key)
        try:
            self.queue.put_nowait(snapshot)
            return True
        except asyncio.QueueFull:
            self.metrics.incr("queue_dropped")
            asyncio.get_running_loop().create_task(self.audit.performance(
                "scan_queue_overflow", level="WARNING", guild_id=snapshot.guild_id, message_id=snapshot.message_id,
                queue_size=self.queue.qsize(), persist=True))
            return False

    def _remember(self, key: str) -> None:
        self._recent[key] = time.monotonic()
        while len(self._recent) > 20000:
            self._recent.popitem(last=False)

    async def _worker(self, index: int) -> None:
        while True:
            snapshot = await self.queue.get()
            try:
                await asyncio.wait_for(self.process(snapshot), timeout=self.settings.scan_timeout_seconds)
            except asyncio.TimeoutError:
                self.metrics.incr("scan_errors")
                await self.audit.performance("scan_timeout", level="WARNING", message_id=snapshot.message_id,
                                             guild_id=snapshot.guild_id, persist=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.metrics.incr("scan_errors")
                await self.audit.system("scan_failed", level="ERROR", message_id=snapshot.message_id,
                                        guild_id=snapshot.guild_id, error=type(exc).__name__, detail=str(exc)[:300])
            finally:
                self.queue.task_done()

    # ------------------------------------------------------------------ core
    async def process(self, snap: MessageSnapshot) -> ScanOutcome:
        started = time.perf_counter()
        correlation_id = f"scan-{uuid.uuid4().hex[:16]}"
        manual = snap.trigger == "manual"
        revision = snap.revision if not manual else f"{snap.revision[:20]}:m{int(time.time())}"

        cfg = await self.guild_config.get(snap.guild_id)
        if not cfg.scan_enabled and not manual:
            return ScanOutcome("skipped", skipped_reason="scanning_disabled")
        if snap.author_is_bot and not self.settings.scan_bot_messages and not manual:
            return ScanOutcome("skipped", skipped_reason="bot_message")
        exempt = self.allowlist.is_exempt(snap.guild_id, snap.author_id, snap.author_role_ids,
                                          [snap.channel_id, *snap.parent_channel_ids])
        if exempt and not manual:
            self.metrics.incr("exempt_skipped")
            return ScanOutcome("skipped", skipped_reason=exempt)
        if not manual and await self.db.fetchval(
                "SELECT 1 FROM scan_results WHERE message_id=? AND revision=?", (snap.message_id, revision)):
            self.metrics.incr("duplicates_skipped")
            return ScanOutcome("skipped", skipped_reason="already_scanned")

        content = snap.content[: self.settings.max_message_chars]

        # --- URL + text -----------------------------------------------------------
        t0 = time.perf_counter()
        allow_domains, deny_domains = self.allowlist.domains(snap.guild_id)
        url_result = self.url_scanner.scan(content, extra_urls=snap.embed_urls, allow_domains=allow_domains,
                                           deny_domains=deny_domains)
        url_ms = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        text_result = self.text_scanner.scan(content, mention_everyone=snap.mention_everyone,
                                             has_urls=bool(url_result.unknown_urls))
        text_ms = (time.perf_counter() - t0) * 1000

        # --- images + verified hashes ------------------------------------------------
        t0 = time.perf_counter()
        images = await self._process_images(snap)
        image_ms = (time.perf_counter() - t0) * 1000
        hash_match: HashMatch | None = None
        for idx, img in enumerate(images):
            if img.ok and img.hashes is not None:
                match = self.hashes.match(img.hashes, cfg.hash_match_threshold, idx)
                if match and (hash_match is None or match.distance < hash_match.distance):
                    hash_match = match
        image_errors = [img.error for img in images if img.error]

        # --- spam -----------------------------------------------------------------
        meaningful = len(content.strip()) >= 10 or bool(url_result.urls) or any(i.ok for i in images)
        fingerprint = content_fingerprint(content, [i.hashes.phash for i in images if i.hashes])
        spam_result = (self.spam.observe(fingerprint, snap.author_id, snap.channel_id, meaningful=meaningful)
                       if not manual else SpamResult())

        # --- AI (only if no verified hash decided it already) ---------------------------
        ai_result: AIResult | None = None
        ai_ms = 0.0
        ai_images = [img.ai_jpeg for img in images if img.ok and img.ai_jpeg]
        local_score = max(text_result.score, url_result.score)
        wants_ai = hash_match is None and (
            bool(ai_images) or local_score >= self.settings.ai_text_min_score or bool(url_result.unknown_urls)
            or bool(spam_result.signals)
        )
        if wants_ai:
            if not cfg.ai_enabled or self.ai is None:
                ai_result = AIResult(AIRequestStatus.DISABLED)
            else:
                t0 = time.perf_counter()
                account_age = (utcnow() - snap.account_created_at).days if snap.account_created_at else None
                ai_result = await self.ai.analyze(
                    text=content, urls=[u.original for u in url_result.urls], images=ai_images,
                    channel_name=snap.channel_name, account_age_days=account_age, correlation_id=correlation_id,
                    guild_id=snap.guild_id, message_id=snap.message_id,
                )
                ai_ms = (time.perf_counter() - t0) * 1000
        if ai_result is not None and ai_result.status is AIRequestStatus.DISABLED and ai_images:
            image_errors.append("ai_disabled")

        # --- risk -------------------------------------------------------------------
        assessment = self.risk.assess(RiskInput(
            text=text_result, urls=url_result, spam=spam_result, hash_match=hash_match, ai=ai_result,
            image_errors=[e for e in image_errors if e not in ("too_small",)],
        ))
        ai_status = ai_result.status.value if ai_result else AIRequestStatus.SKIPPED.value

        outcome = ScanOutcome(assessment.status.value, assessment=assessment, ai_status=ai_status)
        if assessment.needs_review:
            outcome = await self._open_case(snap, assessment, images, url_result.urls, content, ai_result,
                                            hash_match, correlation_id, cfg.auto_delete_verified_hash, outcome)

        total_ms = (time.perf_counter() - started) * 1000
        outcome.duration_ms = round(total_ms, 1)
        await self._store_scan(snap, revision, assessment, ai_status, hash_match, outcome.case_id, total_ms)
        await self.audit.detection(
            "scan_completed", level="INFO" if assessment.needs_review else "DEBUG",
            persist=assessment.needs_review, case_id=outcome.case_id, correlation_id=correlation_id,
            guild_id=snap.guild_id, user_id=snap.author_id, message_id=snap.message_id,
            channel_id=snap.channel_id, category=assessment.category.value, classification=assessment.status.value,
            confidence=assessment.confidence, risk_level=assessment.risk_level.value, risk_score=assessment.score,
            signals=[s.code for s in assessment.signals], review_status="PENDING" if outcome.case_id else "NONE",
            trigger=snap.trigger, ai_status=ai_status,
        )
        self.metrics.incr("messages_scanned")
        for name, ms in (("total", total_ms), ("text", text_ms), ("url", url_ms), ("image", image_ms)):
            self.metrics.observe(name, ms)
        if ai_ms:
            self.metrics.observe("ai", ai_ms)
        await self.audit.performance(
            "scan_timing", level="DEBUG", message_id=snap.message_id, total_ms=round(total_ms, 1),
            text_ms=round(text_ms, 2), url_ms=round(url_ms, 2), image_ms=round(image_ms, 1),
            ai_ms=round(ai_ms, 1), queue_size=self.queue.qsize(),
        )
        return outcome

    async def _process_images(self, snap: MessageSnapshot) -> list[ProcessedImage]:
        results: list[ProcessedImage] = []
        candidates = [a for a in snap.attachments if looks_like_image(a.filename, a.content_type)]
        for att in candidates[: self.settings.max_images_per_message]:
            if att.size > self.settings.max_attachment_bytes:
                results.append(ProcessedImage(att.filename, att.size, att.content_type, error="too_large"))
                continue
            try:
                async with self._image_sem:
                    data = await asyncio.wait_for(att.reader(), timeout=DOWNLOAD_TIMEOUT)
                    processed = await asyncio.to_thread(self.image_scanner.process, data, att.filename,
                                                        att.content_type)
            except asyncio.TimeoutError:
                processed = ProcessedImage(att.filename, att.size, att.content_type, error="download_timeout")
            except Exception as exc:  # noqa: BLE001
                processed = ProcessedImage(att.filename, att.size, att.content_type, error="download_failed")
                await self.audit.api("attachment_download_failed", level="WARNING", message_id=snap.message_id,
                                     error=type(exc).__name__)
            results.append(processed)
        return results

    async def _open_case(self, snap: MessageSnapshot, assessment: RiskAssessment, images: list[ProcessedImage],
                         urls: list, content: str, ai_result: AIResult | None, hash_match: HashMatch | None,
                         correlation_id: str, auto_delete_cfg: bool, outcome: ScanOutcome) -> ScanOutcome:
        analysis = ai_result.analysis if ai_result and ai_result.ok else None
        draft = CaseDraft(
            guild_id=snap.guild_id, channel_id=snap.channel_id, message_id=snap.message_id, user_id=snap.author_id,
            username=snap.author_name, category=assessment.category.value, result_status=assessment.status.value,
            risk_level=assessment.risk_level.value, risk_score=assessment.score, confidence=assessment.confidence,
            priority=assessment.priority.value, signals=assessment.signal_dicts,
            ai_summary=analysis.explanation if analysis else None,
            ai_status=ai_result.status.value if ai_result else None,
            content_excerpt=content[:EXCERPT_CHARS] or None,
            urls=[u.defanged() for u in urls][:10],
            attachments=[img.metadata() for img in images],
            hash_matched=hash_match is not None, matched_hash_id=hash_match.hash_id if hash_match else None,
        )
        case_id, created = await self.cases.create_or_update(draft)
        outcome.case_id, outcome.case_created = case_id, created
        await self.audit.link_correlation(correlation_id, case_id)
        if analysis is not None and ai_result is not None:
            await self.cases.add_event(case_id, "AI_ANALYSIS", None, {
                "model": ai_result.model, "classification": analysis.classification, "category": analysis.category,
                "confidence": analysis.confidence, "risk_level": analysis.risk_level, "signals": analysis.signals,
                "recommended_action": analysis.recommended_action,
                "context_considered": analysis.context_considered, "latency_ms": ai_result.latency_ms,
            })
        elif ai_result is not None and ai_result.status.failed:
            await self.cases.add_event(case_id, "AI_UNAVAILABLE", None, {
                "status": ai_result.status.value, "error_code": ai_result.error_code})
        if created:
            self.metrics.incr("cases_created")

        if hash_match is not None:
            await self.hashes.record_match(hash_match.hash_id, case_id)
            await self.audit.hash("hash_match", case_id=case_id, hash_id=hash_match.hash_id,
                                  hash_value=hash_match.hash_value, hash_algorithm=hash_match.algorithm,
                                  distance=hash_match.distance, category=hash_match.category,
                                  source_message_id=snap.message_id)
            if (assessment.auto_action_allowed and auto_delete_cfg and created and snap.delete is not None
                    and snap.trigger != "manual"):
                outcome.auto_deleted = await self._auto_delete(snap, case_id, hash_match)

        if self.on_case is not None:
            try:
                await self.on_case(case_id, snap, assessment, created)
            except Exception as exc:  # noqa: BLE001
                await self.audit.system("case_alert_failed", level="ERROR", case_id=case_id,
                                        error=type(exc).__name__)
        return outcome

    async def _auto_delete(self, snap: MessageSnapshot, case_id: str, match: HashMatch) -> bool:
        assert snap.delete is not None
        error = None
        try:
            await snap.delete()
            result = ActionResult.SUCCESS
        except Exception as exc:  # noqa: BLE001 - discord.NotFound / Forbidden / HTTPException
            result = ActionResult.FAILED
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
            await self.audit.api("discord_delete_failed", level="ERROR", case_id=case_id,
                                 message_id=snap.message_id, error=error)
        await self.recorder.record(
            case_id=case_id, guild_id=snap.guild_id, target_user_id=snap.author_id, message_id=snap.message_id,
            moderator_id=None, action=ModerationAction.AUTO_DELETE_HASH,
            reason=f"Verified scam hash #{match.hash_id} (distance {match.distance})", result=result, error=error,
            details={"hash_id": match.hash_id, "algorithm": match.algorithm},
        )
        if result is ActionResult.SUCCESS:
            await self.cases.mark_auto_deleted(case_id)
            self.metrics.incr("auto_deleted")
            return True
        return False

    async def _store_scan(self, snap: MessageSnapshot, revision: str, assessment: RiskAssessment, ai_status: str,
                          hash_match: HashMatch | None, case_id: str | None, total_ms: float) -> None:
        try:
            await self.db.execute(
                "INSERT OR IGNORE INTO scan_results(guild_id, channel_id, message_id, user_id, revision, trigger, "
                "status, risk_level, risk_score, category, ai_status, hash_matched, case_id, duration_ms, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (snap.guild_id, snap.channel_id, snap.message_id, snap.author_id, revision, snap.trigger,
                 (ResultStatus.PENDING_REVIEW.value if case_id else assessment.status.value),
                 assessment.risk_level.value, assessment.score, assessment.category.value, ai_status,
                 int(hash_match is not None), case_id, round(total_ms, 1), utc_iso()),
            )
        except Exception as exc:  # noqa: BLE001
            await self.audit.system("scan_result_persist_failed", level="ERROR", error=type(exc).__name__)
