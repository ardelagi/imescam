"""Application configuration.

All settings come from environment variables (or a local ``.env`` file) and are
validated at startup. Validation errors are reported without echoing values so
secrets never end up in logs or the console.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_SQLITE_PREFIXES = ("sqlite+aiosqlite:///", "sqlite:///")


class ConfigError(RuntimeError):
    """Raised when configuration is missing or invalid. Message is secret-free."""


def _parse_id_list(value: object) -> list[int]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [part for part in str(value).replace(";", ",").split(",")]
    result: list[int] = []
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        if not text.isdigit():
            raise ValueError("must be a comma separated list of numeric Discord IDs")
        result.append(int(text))
    return result


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Discord -----------------------------------------------------------
    discord_token: SecretStr
    discord_guild_id: int = Field(gt=0)
    moderator_role_ids: Annotated[list[int], NoDecode]
    admin_role_ids: Annotated[list[int], NoDecode] = Field(default_factory=list)
    alert_channel_id: int = Field(gt=0)

    # --- Gemini ------------------------------------------------------------
    gemini_api_key: SecretStr
    gemini_model: str
    gemini_timeout: float = Field(default=30, ge=1, le=300)
    gemini_max_retries: int = Field(default=2, ge=0, le=5)
    gemini_max_concurrency: int = Field(default=2, ge=1, le=16)
    gemini_requests_per_minute: int = Field(default=10, ge=1, le=1000)
    gemini_max_input_chars: int = Field(default=4000, ge=200, le=20000)
    gemini_max_images: int = Field(default=3, ge=0, le=10)
    gemini_image_max_side: int = Field(default=1024, ge=256, le=3072)
    gemini_structured_output: bool = True
    gemini_cooldown_seconds: int = Field(default=300, ge=10, le=86400)
    ai_text_min_score: float = Field(default=0.2, ge=0, le=1)
    ai_cache_ttl_seconds: int = Field(default=3600, ge=0, le=86400)

    # --- Application -------------------------------------------------------
    app_env: Literal["production", "development", "test"] = "production"
    app_timezone: str = "Asia/Jakarta"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_dir: Path = Path("./logs")
    log_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024 * 1024)
    log_backup_count: int = Field(default=5, ge=1, le=50)

    # --- Moderation policy -------------------------------------------------
    moderation_mode: Literal["hybrid", "monitor"] = "hybrid"
    auto_delete_verified_hash: bool = True
    ai_auto_moderation: bool = False
    review_confidence_min: float = Field(default=0.65, ge=0, le=1)
    review_confidence_high: float = Field(default=0.85, ge=0, le=1)
    review_local_min_score: float = Field(default=0.35, ge=0, le=1)
    timeout_default_minutes: int = Field(default=60, ge=1, le=40320)
    ban_delete_message_seconds: int = Field(default=86400, ge=0, le=604800)

    # --- Scanner limits ----------------------------------------------------
    max_attachment_size_mb: float = Field(default=10, gt=0, le=100)
    max_image_pixels: int = Field(default=20_000_000, ge=10_000, le=200_000_000)
    max_images_per_message: int = Field(default=4, ge=0, le=10)
    max_urls_per_message: int = Field(default=10, ge=1, le=100)
    max_message_chars: int = Field(default=4000, ge=100, le=20000)
    scan_edited_messages: bool = False
    scan_bot_messages: bool = False
    scan_workers: int = Field(default=3, ge=1, le=16)
    scan_queue_max: int = Field(default=500, ge=10, le=10000)
    scan_timeout_seconds: float = Field(default=90, ge=5, le=600)
    hash_match_threshold: int = Field(default=4, ge=0, le=16)
    spam_window_seconds: int = Field(default=120, ge=10, le=3600)
    spam_repeat_threshold: int = Field(default=3, ge=2, le=50)

    # --- Storage -----------------------------------------------------------
    database_url: str = "sqlite+aiosqlite:///./data/ime_anti_scam.db"
    temp_dir: Path = Path("/tmp/ime-anti-scam")
    heartbeat_interval_seconds: int = Field(default=30, ge=5, le=600)

    # ----------------------------------------------------------------------
    @field_validator("moderator_role_ids", "admin_role_ids", mode="before")
    @classmethod
    def _split_ids(cls, value: object) -> list[int]:
        return _parse_id_list(value)

    @field_validator("moderator_role_ids")
    @classmethod
    def _require_moderators(cls, value: list[int]) -> list[int]:
        if not value:
            raise ValueError("at least one moderator role ID is required")
        return value

    @field_validator("discord_token", "gemini_api_key")
    @classmethod
    def _non_empty_secret(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("must not be empty")
        return value

    @field_validator("gemini_model")
    @classmethod
    def _model_id(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must be set to a model ID verified on your Gemini account")
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._/")
        if any(ch not in allowed for ch in value) or ".." in value:
            raise ValueError("contains invalid characters")
        return value

    @field_validator("app_timezone")
    @classmethod
    def _timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("unknown IANA timezone") from exc
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_level(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @field_validator("database_url")
    @classmethod
    def _sqlite_only(cls, value: str) -> str:
        if not value.startswith(_SQLITE_PREFIXES):
            raise ValueError("only sqlite URLs are supported (sqlite+aiosqlite:///path)")
        path = value.split(":///", 1)[1]
        if not path.strip():
            raise ValueError("database path is empty")
        return value

    @model_validator(mode="after")
    def _policy(self) -> "Settings":
        if self.ai_auto_moderation:
            raise ValueError(
                "AI_AUTO_MODERATION=true is not supported: every AI-based action requires moderator approval"
            )
        if self.review_confidence_high < self.review_confidence_min:
            raise ValueError("REVIEW_CONFIDENCE_HIGH must be >= REVIEW_CONFIDENCE_MIN")
        return self

    # ----------------------------------------------------------------------
    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.app_timezone)

    @property
    def database_path(self) -> Path:
        raw = self.database_url.split(":///", 1)[1]
        return Path(raw)

    @property
    def max_attachment_bytes(self) -> int:
        return int(self.max_attachment_size_mb * 1024 * 1024)

    @property
    def auto_delete_enabled(self) -> bool:
        """Hash auto-delete is only active in hybrid mode."""
        return self.moderation_mode == "hybrid" and self.auto_delete_verified_hash

    def secret_values(self) -> list[str]:
        return [self.discord_token.get_secret_value(), self.gemini_api_key.get_secret_value()]

    def safe_summary(self) -> dict[str, object]:
        """Non-secret configuration snapshot for logs and /antiscam status."""
        return {
            "app_env": self.app_env,
            "guild_id": self.discord_guild_id,
            "moderator_roles": len(self.moderator_role_ids),
            "alert_channel_id": self.alert_channel_id,
            "gemini_model": self.gemini_model,
            "moderation_mode": self.moderation_mode,
            "auto_delete_verified_hash": self.auto_delete_verified_hash,
            "ai_auto_moderation": self.ai_auto_moderation,
            "review_confidence_min": self.review_confidence_min,
            "review_confidence_high": self.review_confidence_high,
            "scan_edited_messages": self.scan_edited_messages,
            "scan_bot_messages": self.scan_bot_messages,
            "max_attachment_size_mb": self.max_attachment_size_mb,
            "max_image_pixels": self.max_image_pixels,
            "max_urls_per_message": self.max_urls_per_message,
            "timezone": self.app_timezone,
        }


def format_validation_error(exc: ValidationError) -> str:
    """Render a ValidationError without including any input values."""
    lines = ["Invalid configuration:"]
    for err in exc.errors(include_input=False, include_url=False):
        loc = ".".join(str(part) for part in err.get("loc", ())) or "settings"
        msg = err.get("msg", "invalid value")
        if err.get("type") == "missing":
            msg = "is required but not set"
        lines.append(f"  - {loc.upper()}: {msg}")
    return "\n".join(lines)


def load_settings(**overrides: object) -> Settings:
    try:
        return Settings(**overrides)  # type: ignore[arg-type]
    except ValidationError as exc:
        raise ConfigError(format_validation_error(exc)) from None
