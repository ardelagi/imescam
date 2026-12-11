"""Risk engine - combines local scanners, hash matches, spam and AI output.

The engine is deliberately independent from Gemini: AI output is one input
among several. Key policies:

* A verified-hash match is the only path to an automatic action.
* AI confidence thresholds (REVIEW_CONFIDENCE_MIN / _HIGH) only set review
  PRIORITY; they never authorize an action.
* AI failure (error, timeout, rate limit, invalid output) is UNKNOWN - never SAFE.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from app.ai.schemas import AIResult
from app.core.enums import AIRequestStatus, Category, ResultStatus, ReviewPriority, RiskLevel
from app.core.models import HashMatch, Signal, SpamResult, TextScanResult, UrlScanResult, combine_weights


@dataclass(slots=True)
class RiskInput:
    text: TextScanResult
    urls: UrlScanResult
    spam: SpamResult
    hash_match: HashMatch | None = None
    ai: AIResult | None = None
    image_errors: list[str] = field(default_factory=list)
    allowlisted_context: bool = False


@dataclass(slots=True)
class RiskAssessment:
    status: ResultStatus
    risk_level: RiskLevel
    score: float
    local_score: float
    confidence: float | None
    category: Category
    priority: ReviewPriority
    signals: list[Signal]
    needs_review: bool
    auto_action_allowed: bool
    reasons: list[str]

    @property
    def signal_dicts(self) -> list[dict]:
        return [s.as_dict() for s in self.signals]


def _level_for(score: float) -> RiskLevel:
    if score >= 0.85:
        return RiskLevel.CRITICAL
    if score >= 0.65:
        return RiskLevel.HIGH
    if score >= 0.35:
        return RiskLevel.MEDIUM
    if score > 0.05:
        return RiskLevel.LOW
    return RiskLevel.NONE


def _max_level(*levels: RiskLevel) -> RiskLevel:
    return max(levels, key=lambda lv: lv.rank)


class RiskEngine:
    def __init__(self, review_min: float = 0.65, review_high: float = 0.85, local_review_min: float = 0.35,
                 auto_delete_enabled: bool = True) -> None:
        self.review_min = review_min
        self.review_high = review_high
        self.local_review_min = local_review_min
        self.auto_delete_enabled = auto_delete_enabled

    def assess(self, data: RiskInput) -> RiskAssessment:
        local_signals: list[Signal] = [*data.text.signals, *data.urls.signals, *data.spam.signals]
        local_score = combine_weights(local_signals)
        signals = list(local_signals)
        reasons: list[str] = []

        # --- 1. verified hash: the only automatic path -----------------------------
        if data.hash_match is not None:
            hm = data.hash_match
            signals.insert(0, Signal("verified_scam_hash", 1.0,
                                     f"Image matches verified scam hash #{hm.hash_id} ({hm.algorithm}, "
                                     f"distance {hm.distance})", "hash", Category.KNOWN_SCAM_IMAGE))
            reasons.append("verified_hash_match")
            return RiskAssessment(
                status=ResultStatus.SCAM, risk_level=RiskLevel.CRITICAL, score=1.0, local_score=local_score,
                confidence=None, category=_safe_category(hm.category, Category.KNOWN_SCAM_IMAGE),
                priority=ReviewPriority.HIGH, signals=signals, needs_review=True,
                auto_action_allowed=self.auto_delete_enabled, reasons=reasons,
            )

        local_category = self._dominant_category(local_signals)
        ai = data.ai
        ai_ok = ai is not None and ai.ok
        ai_failed = ai is not None and ai.status.failed

        status: ResultStatus
        confidence: float | None = None
        category = local_category
        score = local_score

        if ai_ok:
            assert ai is not None and ai.analysis is not None
            analysis = ai.analysis
            confidence = analysis.confidence
            signals.append(Signal(
                f"ai_{analysis.classification.lower()}", analysis.confidence if analysis.classification == "SCAM" else 0.0,
                f"Gemini: {analysis.classification} / {analysis.category} (confidence {analysis.confidence:.2f})",
                "ai", _safe_category(analysis.category, Category.OTHER),
            ))
            if analysis.classification == "SCAM":
                ai_cat = _safe_category(analysis.category, local_category)
                category = ai_cat if ai_cat is not Category.NONE else local_category
                score = max(local_score, combine_weights([*local_signals, Signal("ai", analysis.confidence * 0.9,
                                                                                  "", "ai")]))
                status = ResultStatus.SCAM if analysis.confidence >= self.review_min else ResultStatus.SUSPICIOUS
                reasons.append(f"ai_scam_confidence_{analysis.confidence:.2f}")
            elif analysis.classification == "UNKNOWN":
                status = ResultStatus.SUSPICIOUS if local_score >= self.local_review_min else ResultStatus.UNKNOWN
                reasons.append("ai_unknown")
            else:  # SAFE
                if local_score >= 0.65:
                    status = ResultStatus.SUSPICIOUS
                    reasons.append("ai_safe_but_strong_local_signals")
                else:
                    status = ResultStatus.SAFE
                    score = round(local_score * 0.5, 4)
                    reasons.append("ai_safe")
        elif ai_failed:
            assert ai is not None
            status = ResultStatus.UNKNOWN
            signals.append(Signal("ai_unavailable", 0.0,
                                  f"AI analysis unavailable ({ai.status.value}); result is UNKNOWN, not SAFE",
                                  "ai", None))
            reasons.append(f"ai_failed_{ai.status.value.lower()}")
        else:
            # AI not requested (no images and weak text) - decide on local evidence only.
            if local_score >= self.local_review_min:
                status = ResultStatus.SUSPICIOUS
                reasons.append("local_signals")
            else:
                status = ResultStatus.SAFE
                reasons.append("no_significant_signals")

        if data.image_errors:
            signals.append(Signal("image_unprocessed", 0.0,
                                  f"Image(s) could not be analyzed: {', '.join(sorted(set(data.image_errors)))[:120]}",
                                  "image", None))
            if status is ResultStatus.SAFE:
                status = ResultStatus.UNKNOWN
                reasons.append("image_not_scanned")

        risk_level = _level_for(score)
        if ai_ok and ai is not None and ai.analysis is not None and ai.analysis.classification == "SCAM":
            risk_level = _max_level(risk_level, RiskLevel(ai.analysis.risk_level))
        if status is ResultStatus.SAFE:
            risk_level = RiskLevel.NONE if score <= 0.05 else RiskLevel.LOW

        needs_review = status in (ResultStatus.SCAM, ResultStatus.SUSPICIOUS) or (
            status is ResultStatus.UNKNOWN and (local_score >= self.local_review_min
                                               or (ai_failed and local_score >= 0.2))
        )
        priority = self._priority(status, confidence, local_score, risk_level)
        if category is Category.NONE and needs_review:
            category = Category.OTHER

        return RiskAssessment(
            status=status, risk_level=risk_level, score=round(score, 4), local_score=local_score,
            confidence=confidence, category=category, priority=priority, signals=signals,
            needs_review=needs_review, auto_action_allowed=False, reasons=reasons,
        )

    def _priority(self, status: ResultStatus, confidence: float | None, local_score: float,
                  level: RiskLevel) -> ReviewPriority:
        if status is ResultStatus.SAFE:
            return ReviewPriority.LOW
        if confidence is not None and status is ResultStatus.SCAM and confidence >= self.review_high:
            return ReviewPriority.HIGH
        if local_score >= 0.65 or level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            return ReviewPriority.HIGH
        if confidence is not None and confidence >= self.review_min:
            return ReviewPriority.NORMAL
        if status is ResultStatus.SUSPICIOUS:
            return ReviewPriority.NORMAL
        return ReviewPriority.LOW

    @staticmethod
    def _dominant_category(signals: list[Signal]) -> Category:
        weights: Counter[Category] = Counter()
        for s in signals:
            if s.category is not None and s.weight > 0:
                weights[s.category] += s.weight
        return weights.most_common(1)[0][0] if weights else Category.NONE


def _safe_category(value: str | None, default: Category) -> Category:
    try:
        return Category(value) if value else default
    except ValueError:
        return default


AI_FAILURE_STATUSES = {s for s in AIRequestStatus if s.failed}
