from app.ai.schemas import AIAnalysis, AIResult
from app.core.enums import AIRequestStatus, Category, ResultStatus, ReviewPriority
from app.core.models import HashMatch, SpamResult
from app.scanners.text_scanner import TextScanner
from app.scanners.url_scanner import UrlScanner
from app.services.risk_engine import RiskEngine, RiskInput

engine = RiskEngine(0.65, 0.85, 0.35, auto_delete_enabled=True)


def inp(text="", ai=None, hash_match=None, image_errors=None):
    return RiskInput(text=TextScanner().scan(text), urls=UrlScanner().scan(text), spam=SpamResult(),
                     hash_match=hash_match, ai=ai, image_errors=image_errors or [])


def ai_result(classification, confidence, category="FAKE_NITRO", risk="HIGH"):
    return AIResult(AIRequestStatus.OK, AIAnalysis(classification=classification, category=category,
                                                   confidence=confidence, risk_level=risk))


def test_verified_hash_is_the_only_auto_action():
    r = engine.assess(inp(hash_match=HashMatch(1, "phash", "f" * 16, 2, "KNOWN_SCAM_IMAGE")))
    assert r.status is ResultStatus.SCAM and r.auto_action_allowed and r.category is Category.KNOWN_SCAM_IMAGE


def test_high_confidence_ai_never_allows_auto_action():
    r = engine.assess(inp("free nitro claim", ai=ai_result("SCAM", 0.99)))
    assert r.status is ResultStatus.SCAM
    assert r.auto_action_allowed is False and r.needs_review
    assert r.priority is ReviewPriority.HIGH


def test_low_confidence_scam_is_suspicious():
    r = engine.assess(inp("hello", ai=ai_result("SCAM", 0.5)))
    assert r.status is ResultStatus.SUSPICIOUS and r.needs_review


def test_ai_failure_is_unknown_never_safe():
    for status in (AIRequestStatus.TIMEOUT, AIRequestStatus.RATE_LIMITED, AIRequestStatus.INVALID_RESPONSE,
                   AIRequestStatus.QUOTA_EXHAUSTED, AIRequestStatus.SERVER_ERROR):
        r = engine.assess(inp("hi there", ai=AIResult(status)))
        assert r.status is ResultStatus.UNKNOWN, status
        assert not r.auto_action_allowed


def test_ai_failure_with_local_signals_goes_to_review():
    r = engine.assess(inp("kirim kode OTP kamu ke admin", ai=AIResult(AIRequestStatus.TIMEOUT)))
    assert r.status is ResultStatus.UNKNOWN and r.needs_review


def test_ai_safe_but_strong_local_evidence_is_reviewed():
    r = engine.assess(inp("claim at https://dlscord-nitro.gift/login", ai=ai_result("SAFE", 0.9, "NONE", "NONE")))
    assert r.status is ResultStatus.SUSPICIOUS and r.needs_review


def test_benign_message_is_safe():
    r = engine.assess(inp("anyone up for a heist tonight? uang ic dibagi rata", ai=ai_result("SAFE", 0.9, "NONE", "NONE")))
    assert r.status is ResultStatus.SAFE and not r.needs_review


def test_unprocessable_image_is_not_safe():
    r = engine.assess(inp("look", image_errors=["invalid_image"]))
    assert r.status is ResultStatus.UNKNOWN


def test_ai_unknown_with_weak_local_stays_unknown():
    r = engine.assess(inp("hello", ai=ai_result("UNKNOWN", 0.4, "OTHER", "LOW")))
    assert r.status is ResultStatus.UNKNOWN and not r.needs_review
