"""End-to-end pipeline tests with a fake Gemini client and fake Discord message."""

import json
from types import SimpleNamespace

from app.ai.gemini_client import GeminiAnalyzer
from app.core.enums import AIRequestStatus
from app.moderation.recorder import ModerationRecorder
from app.scanners.image_scanner import ImageScanner
from app.services.allowlist_service import AllowlistService
from app.services.case_service import CaseService
from app.services.guild_config import GuildConfigService
from app.services.hash_service import HashService
from app.services.metrics import Metrics
from app.services.scan_pipeline import AttachmentRef, MessageSnapshot, ScanPipeline
from tests.conftest import make_image

SCAM = {"classification": "SCAM", "category": "FAKE_NITRO", "confidence": 0.95, "risk_level": "HIGH",
        "signals": ["nitro"], "explanation": "Fake nitro.", "recommended_action": "URGENT_REVIEW",
        "context_considered": []}


class Models:
    def __init__(self, text):
        self.text, self.calls = text, 0

    async def generate_content(self, **_):
        self.calls += 1
        if isinstance(self.text, Exception):
            raise self.text
        return SimpleNamespace(parsed=None, text=self.text, usage_metadata=None, prompt_feedback=None)


async def build(settings, db, audit, ai_text=json.dumps(SCAM)):
    s = settings.model_copy(update={"gemini_requests_per_minute": 1000, "gemini_max_retries": 0})
    models = Models(ai_text)
    ai = GeminiAnalyzer(s, audit, client=SimpleNamespace(aio=SimpleNamespace(models=models)))
    hashes, allowlist = HashService(db, audit), AllowlistService(db, audit)
    cases_seen = []

    async def on_case(case_id, snap, assessment, created):
        cases_seen.append((case_id, created))

    pipeline = ScanPipeline(settings=s, db=db, audit=audit, metrics=Metrics(), hashes=hashes, allowlist=allowlist,
                            guild_config=GuildConfigService(db, s, audit), ai=ai, cases=CaseService(db, s.tz),
                            recorder=ModerationRecorder(db, audit), on_case=on_case)
    return pipeline, models, hashes, allowlist, cases_seen


def snap(content="", images=(), message_id=100, deleted=None, trigger="create"):
    async def _delete():
        deleted.append(message_id)

    atts = []
    for i, data in enumerate(images):
        async def reader(d=data):
            return d
        atts.append(AttachmentRef(i, f"img{i}.png", len(data), "image/png", reader))
    return MessageSnapshot(guild_id=1357345255728480356, channel_id=5, message_id=message_id, author_id=7,
                           author_name="scammer", author_is_bot=False, content=content, attachments=atts,
                           channel_name="general", delete=_delete if deleted is not None else None, trigger=trigger)


async def test_ai_scam_creates_case_but_never_deletes(settings, db, audit):
    pipeline, models, *_rest, seen = await build(settings, db, audit)
    deleted = []
    out = await pipeline.process(snap("FREE NITRO claim https://dlscord-gift.com/x", deleted=deleted))
    assert out.status == "SCAM" and out.case_id and out.case_created
    assert deleted == [] and out.auto_deleted is False
    assert models.calls == 1 and seen == [(out.case_id, True)]
    # AI log linked to case via correlation id
    linked = await db.fetchval("SELECT COUNT(*) FROM audit_logs WHERE category='ai' AND case_id=?", (out.case_id,))
    assert linked == 1


async def test_duplicate_message_not_rescanned(settings, db, audit):
    pipeline, models, *_ = await build(settings, db, audit)
    s = snap("FREE NITRO claim https://dlscord-gift.com/x")
    await pipeline.process(s)
    second = await pipeline.process(s)
    assert second.skipped_reason == "already_scanned" and models.calls == 1


async def test_verified_hash_auto_deletes_without_ai(settings, db, audit):
    pipeline, models, hashes, *_ = await build(settings, db, audit)
    img = make_image()
    phash = ImageScanner(10**7, 10**8).process(img, "a.png", "image/png").hashes.phash
    await hashes.add(hash_value=phash, algorithm="phash", category="FAKE_NITRO", verified_by=1)
    deleted = []
    out = await pipeline.process(snap("", images=[img], deleted=deleted))
    assert out.auto_deleted and deleted == [100] and models.calls == 0
    action = await db.fetchone("SELECT action, moderator_id, result FROM moderation_actions")
    assert tuple(action) == ("AUTO_DELETE_HASH", None, "SUCCESS")


async def test_manual_scan_never_auto_deletes(settings, db, audit):
    pipeline, _, hashes, *_ = await build(settings, db, audit)
    img = make_image()
    phash = ImageScanner(10**7, 10**8).process(img, "a.png", "image/png").hashes.phash
    await hashes.add(hash_value=phash, algorithm="phash", category="FAKE_NITRO", verified_by=1)
    deleted = []
    out = await pipeline.process(snap("", images=[img], deleted=deleted, trigger="manual"))
    assert out.case_id and not out.auto_deleted and deleted == []


async def test_monitor_mode_does_not_auto_delete(settings, db, audit):
    monitor = settings.model_copy(update={"moderation_mode": "monitor"})
    pipeline, _, hashes, *_ = await build(monitor, db, audit)
    img = make_image()
    await hashes.add(hash_value=ImageScanner(10**7, 10**8).process(img, "a", None).hashes.phash,
                     algorithm="phash", category="FAKE_NITRO", verified_by=1)
    deleted = []
    out = await pipeline.process(snap("", images=[img], deleted=deleted))
    assert out.case_id and deleted == []


async def test_ai_outage_with_image_is_unknown_not_safe(settings, db, audit):
    pipeline, *_ = await build(settings, db, audit, ai_text=TimeoutError("boom"))
    out = await pipeline.process(snap("look at this", images=[make_image("hello")]))
    assert out.status == "UNKNOWN" and out.ai_status == AIRequestStatus.TIMEOUT.value


async def test_benign_text_skips_ai(settings, db, audit):
    pipeline, models, *_ = await build(settings, db, audit)
    out = await pipeline.process(snap("gas heist nanti malam? uang ic dibagi rata ya"))
    assert out.status == "SAFE" and models.calls == 0 and out.case_id is None


async def test_allowlisted_user_skipped(settings, db, audit):
    pipeline, models, _, allowlist, _ = await build(settings, db, audit)
    from app.core.enums import AllowEntryType
    await allowlist.allow(1357345255728480356, AllowEntryType.USER, "7", 1)
    out = await pipeline.process(snap("FREE NITRO claim https://dlscord-gift.com/x"))
    assert out.skipped_reason == "user_allowlisted" and models.calls == 0


async def test_queue_submit_dedupes(settings, db, audit):
    pipeline, *_ = await build(settings, db, audit)
    s = snap("hello there friend")
    assert pipeline.submit(s) is True
    assert pipeline.submit(s) is False
