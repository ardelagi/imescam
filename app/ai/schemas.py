"""Strict schema for Gemini output + the JSON schema sent as structured-output contract."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.enums import AIRequestStatus, Category

AI_CATEGORIES = tuple(c.value for c in Category if c is not Category.KNOWN_SCAM_IMAGE)
ClassificationT = Literal["SCAM", "SAFE", "UNKNOWN"]
RiskLevelT = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RecommendedActionT = Literal["NONE", "MONITOR", "REVIEW", "URGENT_REVIEW"]
CategoryT = Literal[
    "CRYPTO_SCAM", "FAKE_INVESTMENT", "PHISHING", "FAKE_NITRO", "FAKE_GIVEAWAY", "STAFF_IMPERSONATION",
    "MALICIOUS_URL", "CREDENTIAL_HARVESTING", "FAKE_DONATION", "FAKE_QRIS", "SPAM_SCAM", "OTHER", "NONE",
]

MAX_SIGNALS = 10
MAX_SIGNAL_LEN = 200
MAX_EXPLANATION_LEN = 1000


class AIAnalysis(BaseModel):
    """Validated AI verdict. The AI can only *recommend*; it never authorizes actions."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    classification: ClassificationT
    category: CategoryT
    confidence: float = Field(ge=0.0, le=1.0)
    risk_level: RiskLevelT
    signals: list[str] = Field(default_factory=list)
    explanation: str = ""
    recommended_action: RecommendedActionT = "REVIEW"
    context_considered: list[str] = Field(default_factory=list)

    @field_validator("classification", "category", "risk_level", "recommended_action", mode="before")
    @classmethod
    def _upper(cls, value: Any) -> Any:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("confidence", mode="before")
    @classmethod
    def _finite(cls, value: Any) -> Any:
        if isinstance(value, (int, float)) and (math.isnan(value) or math.isinf(value)):
            raise ValueError("confidence must be finite")
        return value

    @field_validator("signals", "context_considered", mode="before")
    @classmethod
    def _clip_list(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError("must be a list of strings")
        return [str(v)[:MAX_SIGNAL_LEN] for v in value if str(v).strip()][:MAX_SIGNALS]

    @field_validator("explanation", mode="before")
    @classmethod
    def _clip_explanation(cls, value: Any) -> Any:
        return "" if value is None else str(value)[:MAX_EXPLANATION_LEN]

    @model_validator(mode="after")
    def _consistency(self) -> "AIAnalysis":
        if self.classification == "SCAM" and self.category == "NONE":
            self.category = "OTHER"
        if self.classification == "SAFE" and self.risk_level in ("HIGH", "CRITICAL"):
            # Contradictory output - downgrade to UNKNOWN rather than trust either half.
            self.classification = "UNKNOWN"
        return self


# Hand-written JSON Schema (no $ref/$defs) for Gemini structured output.
GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "classification": {"type": "string", "enum": ["SCAM", "SAFE", "UNKNOWN"]},
        "category": {"type": "string", "enum": list(AI_CATEGORIES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "risk_level": {"type": "string", "enum": ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "signals": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_SIGNALS},
        "explanation": {"type": "string"},
        "recommended_action": {"type": "string", "enum": ["NONE", "MONITOR", "REVIEW", "URGENT_REVIEW"]},
        "context_considered": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_SIGNALS},
    },
    "required": ["classification", "category", "confidence", "risk_level", "signals", "explanation",
                 "recommended_action", "context_considered"],
    "propertyOrdering": ["classification", "category", "confidence", "risk_level", "signals",
                         "explanation", "recommended_action", "context_considered"],
}


@dataclass(slots=True)
class AIResult:
    """Outcome of one analysis attempt (including failures)."""

    status: AIRequestStatus
    analysis: AIAnalysis | None = None
    model: str = ""
    input_type: str = "none"  # text | image | text+image
    latency_ms: float = 0.0
    retries: int = 0
    error_code: str | None = None
    prompt_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    cached: bool = False
    request_ts: str | None = None
    response_ts: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status is AIRequestStatus.OK and self.analysis is not None
