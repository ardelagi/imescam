"""Shared enumerations. Values are persisted in SQLite - do not rename."""

from __future__ import annotations

from enum import StrEnum


class LogCategory(StrEnum):
    SYSTEM = "system"
    DETECTION = "detection"
    AI = "ai"
    MODERATION = "moderation"
    HASH = "hash"
    SECURITY = "security"
    API = "api"
    PERFORMANCE = "performance"


class ResultStatus(StrEnum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    SCAM = "SCAM"
    UNKNOWN = "UNKNOWN"
    PENDING_REVIEW = "PENDING_REVIEW"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class ReviewStatus(StrEnum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class RiskLevel(StrEnum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(self.value)


class ReviewPriority(StrEnum):
    LOW = "LOW"
    NORMAL = "NORMAL"
    HIGH = "HIGH"


class Category(StrEnum):
    CRYPTO_SCAM = "CRYPTO_SCAM"
    FAKE_INVESTMENT = "FAKE_INVESTMENT"
    PHISHING = "PHISHING"
    FAKE_NITRO = "FAKE_NITRO"
    FAKE_GIVEAWAY = "FAKE_GIVEAWAY"
    STAFF_IMPERSONATION = "STAFF_IMPERSONATION"
    MALICIOUS_URL = "MALICIOUS_URL"
    CREDENTIAL_HARVESTING = "CREDENTIAL_HARVESTING"
    FAKE_DONATION = "FAKE_DONATION"
    FAKE_QRIS = "FAKE_QRIS"
    SPAM_SCAM = "SPAM_SCAM"
    KNOWN_SCAM_IMAGE = "KNOWN_SCAM_IMAGE"
    OTHER = "OTHER"
    NONE = "NONE"


class ModerationAction(StrEnum):
    AUTO_DELETE_HASH = "AUTO_DELETE_HASH"
    DELETE_MESSAGE = "DELETE_MESSAGE"
    TIMEOUT_MEMBER = "TIMEOUT_MEMBER"
    BAN_MEMBER = "BAN_MEMBER"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    DISMISS_REPORT = "DISMISS_REPORT"


class ActionResult(StrEnum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"


class AIRequestStatus(StrEnum):
    OK = "OK"
    SKIPPED = "SKIPPED"
    DISABLED = "DISABLED"
    TIMEOUT = "TIMEOUT"
    RATE_LIMITED = "RATE_LIMITED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    SERVER_ERROR = "SERVER_ERROR"
    CLIENT_ERROR = "CLIENT_ERROR"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"
    ERROR = "ERROR"

    @property
    def failed(self) -> bool:
        return self not in (AIRequestStatus.OK, AIRequestStatus.SKIPPED, AIRequestStatus.DISABLED)


class AllowEntryType(StrEnum):
    USER = "user"
    ROLE = "role"
    CHANNEL = "channel"
    DOMAIN = "domain"


class ListType(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
