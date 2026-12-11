"""Gemini Developer API client (official ``google-genai`` SDK).

Guarantees:
* Never raises to the caller - every failure becomes an ``AIResult`` with a
  failed status, which the risk engine treats as UNKNOWN (never SAFE).
* Bounded: concurrency semaphore, token-bucket rate limit, request timeout,
  limited retries with exponential backoff + jitter, quota circuit breaker.
* Deduplicated: identical content is served from a TTL cache and concurrent
  identical requests share one in-flight call.
* Private: only the message text (truncated), extracted URLs, channel name,
  account age and re-encoded images are sent. No user IDs or usernames.
  The API key / headers are never logged.
"""

from __future__ import annotations

import asyncio
import hashlib
import random
import re
import time
from typing import Any

from pydantic import ValidationError

from app.ai.prompts import SYSTEM_INSTRUCTION, build_user_prompt
from app.ai.rate_limiter import AsyncRateLimiter, TTLCache
from app.ai.schemas import GEMINI_RESPONSE_SCHEMA, AIAnalysis, AIResult
from app.config import Settings
from app.core.enums import AIRequestStatus
from app.core.timeutil import utc_iso
from app.services.audit import AuditService

PROVIDER = "google-gemini"
_RETRY_DELAY = re.compile(r"retry(?:Delay| in)\W+(\d+(?:\.\d+)?)s", re.IGNORECASE)
_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def _build_sdk_client(settings: Settings) -> Any:
    from google import genai
    from google.genai import types

    return genai.Client(
        api_key=settings.gemini_api_key.get_secret_value(),
        http_options=types.HttpOptions(
            timeout=int(settings.gemini_timeout * 1000),
            retry_options=types.HttpRetryOptions(attempts=1),  # retries are handled here
        ),
    )


class GeminiAnalyzer:
    MAX_BACKOFF = 20.0

    def __init__(self, settings: Settings, audit: AuditService, client: Any | None = None) -> None:
        self.settings = settings
        self.audit = audit
        self.model = settings.gemini_model
        self.timeout = settings.gemini_timeout
        self.max_retries = settings.gemini_max_retries
        self._client = client if client is not None else _build_sdk_client(settings)
        self._sem = asyncio.Semaphore(settings.gemini_max_concurrency)
        self._limiter = AsyncRateLimiter(settings.gemini_requests_per_minute, 60.0)
        self._cache: TTLCache[AIResult] = TTLCache(settings.ai_cache_ttl_seconds)
        self._inflight: dict[str, asyncio.Future[AIResult]] = {}
        self._circuit_until = 0.0
        self._circuit_reason: str | None = None
        self._structured = settings.gemini_structured_output
        self.stats = {"requests": 0, "ok": 0, "failed": 0, "cache_hits": 0, "retries": 0}
        self.last_error: str | None = None
        self.last_latency_ms: float | None = None

    # ------------------------------------------------------------------ status
    @property
    def circuit_open(self) -> bool:
        return time.monotonic() < self._circuit_until

    def status_summary(self) -> dict[str, Any]:
        return {
            "provider": PROVIDER,
            "model": self.model,
            "circuit_open": self.circuit_open,
            "circuit_reason": self._circuit_reason if self.circuit_open else None,
            "structured_output": self._structured,
            "last_error": self.last_error,
            "last_latency_ms": self.last_latency_ms,
            **self.stats,
        }

    def _open_circuit(self, reason: str) -> None:
        self._circuit_until = time.monotonic() + self.settings.gemini_cooldown_seconds
        self._circuit_reason = reason

    # ------------------------------------------------------------------ public
    async def analyze(
        self,
        *,
        text: str,
        urls: list[str],
        images: list[bytes],
        channel_name: str | None,
        account_age_days: int | None,
        correlation_id: str,
        guild_id: int | None = None,
        message_id: int | None = None,
    ) -> AIResult:
        images = images[: self.settings.gemini_max_images]
        input_type = "text+image" if images and text.strip() else ("image" if images else "text")
        prompt = build_user_prompt(
            text=text, urls=urls, channel_name=channel_name, account_age_days=account_age_days,
            image_count=len(images), max_chars=self.settings.gemini_max_input_chars,
        )
        key = self._fingerprint(prompt, images)

        cached = self._cache.get(key)
        if cached is not None:
            self.stats["cache_hits"] += 1
            result = AIResult(**{**_result_fields(cached), "cached": True, "retries": 0})
            await self._log(result, correlation_id, guild_id, message_id)
            return result

        if self.circuit_open:
            result = AIResult(AIRequestStatus.CIRCUIT_OPEN, model=self.model, input_type=input_type,
                              error_code=self._circuit_reason, request_ts=utc_iso(), response_ts=utc_iso())
            await self._log(result, correlation_id, guild_id, message_id)
            return result

        existing = self._inflight.get(key)
        if existing is not None:
            result = await asyncio.shield(existing)
            return AIResult(**{**_result_fields(result), "cached": True})

        future: asyncio.Future[AIResult] = asyncio.get_running_loop().create_future()
        self._inflight[key] = future
        try:
            result = await self._run(prompt, images, input_type)
            if result.ok:
                self._cache.set(key, result)
            future.set_result(result)
        except BaseException as exc:  # pragma: no cover - defensive: never propagate
            result = AIResult(AIRequestStatus.ERROR, model=self.model, input_type=input_type,
                              error_code=type(exc).__name__)
            if not future.done():
                future.set_result(result)
            if isinstance(exc, asyncio.CancelledError):
                raise
        finally:
            self._inflight.pop(key, None)
        await self._log(result, correlation_id, guild_id, message_id)
        return result

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _fingerprint(prompt: str, images: list[bytes]) -> str:
        digest = hashlib.sha256(prompt.encode("utf-8"))
        for img in images:
            digest.update(hashlib.sha256(img).digest())
        return digest.hexdigest()

    def _build_request(self, prompt: str, images: list[bytes]) -> tuple[list[Any], Any]:
        from google.genai import types

        parts: list[Any] = [types.Part.from_text(text=prompt)]
        parts.extend(types.Part.from_bytes(data=img, mime_type="image/jpeg") for img in images)
        config_kwargs: dict[str, Any] = {
            "system_instruction": SYSTEM_INSTRUCTION,
            "response_mime_type": "application/json",
            "candidate_count": 1,
        }
        if self._structured:
            config_kwargs["response_json_schema"] = GEMINI_RESPONSE_SCHEMA
        return [types.Content(role="user", parts=parts)], types.GenerateContentConfig(**config_kwargs)

    async def _run(self, prompt: str, images: list[bytes], input_type: str) -> AIResult:
        request_ts = utc_iso()
        started = time.perf_counter()
        retries = 0
        status = AIRequestStatus.ERROR
        error_code: str | None = None
        self.stats["requests"] += 1

        if not await self._limiter.acquire(timeout=self.timeout):
            return self._finish(AIRequestStatus.RATE_LIMITED, None, input_type, request_ts, started, 0,
                                "local_rate_limit", None)

        async with self._sem:
            attempt = 0
            structured_fallback_used = False
            while True:
                retry_after: float | None = None
                try:
                    contents, config = self._build_request(prompt, images)
                    response = await asyncio.wait_for(
                        self._client.aio.models.generate_content(model=self.model, contents=contents,
                                                                 config=config),
                        timeout=self.timeout + 5,
                    )
                    analysis, parse_error = self._parse(response)
                    if analysis is not None:
                        return self._finish(AIRequestStatus.OK, analysis, input_type, request_ts, started,
                                            retries, None, response)
                    status, error_code = AIRequestStatus.INVALID_RESPONSE, parse_error
                    retryable = True
                except asyncio.TimeoutError:
                    status, error_code, retryable = AIRequestStatus.TIMEOUT, "timeout", True
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    status, error_code, retryable, retry_after = self._classify_exception(exc)
                    if (status is AIRequestStatus.CLIENT_ERROR and self._structured
                            and not structured_fallback_used and error_code in {"400", "INVALID_ARGUMENT"}):
                        # Model may not support response_json_schema: fall back to JSON mode once.
                        self._structured = False
                        structured_fallback_used = True
                        await self.audit.api("gemini_structured_output_disabled", level="WARNING",
                                             provider=PROVIDER, model=self.model, error_code=error_code)
                        continue

                await self.audit.api("gemini_request_failed", level="WARNING", provider=PROVIDER,
                                     model=self.model, status=status.value, error_code=error_code,
                                     attempt=attempt + 1, will_retry=retryable and attempt < self.max_retries)
                if not retryable or attempt >= self.max_retries:
                    return self._finish(status, None, input_type, request_ts, started, retries, error_code,
                                        None)
                attempt += 1
                retries += 1
                self.stats["retries"] += 1
                delay = retry_after if retry_after is not None else min(
                    self.MAX_BACKOFF, (2 ** (attempt - 1)) + random.uniform(0, 0.5))
                await asyncio.sleep(min(delay, self.MAX_BACKOFF))

    def _classify_exception(self, exc: Exception) -> tuple[AIRequestStatus, str, bool, float | None]:
        code = getattr(exc, "code", None)
        api_status = str(getattr(exc, "status", "") or "")
        message = str(getattr(exc, "message", "") or exc)
        retry_after = None
        if m := _RETRY_DELAY.search(str(getattr(exc, "details", "")) + " " + message):
            try:
                retry_after = min(float(m.group(1)), 30.0)
            except ValueError:
                retry_after = None
        if isinstance(code, int):
            if code == 429:
                lowered = message.lower()
                if "quota" in lowered and ("exceeded" in lowered or "per day" in lowered or "billing" in lowered):
                    self._open_circuit("quota_exhausted")
                    return AIRequestStatus.QUOTA_EXHAUSTED, "429_quota", False, None
                return AIRequestStatus.RATE_LIMITED, "429", True, retry_after
            if code >= 500:
                return AIRequestStatus.SERVER_ERROR, str(code), True, retry_after
            if code in (401, 403):
                self._open_circuit(f"auth_{code}")
                return AIRequestStatus.CLIENT_ERROR, str(code), False, None
            if code == 404:
                self._open_circuit("model_not_found")
                return AIRequestStatus.CLIENT_ERROR, "404_model_not_found", False, None
            return AIRequestStatus.CLIENT_ERROR, (api_status or str(code)) if code != 400 else "400", False, None
        # Network-level errors (connection reset, DNS ...) are retryable.
        return AIRequestStatus.ERROR, type(exc).__name__, True, None

    @staticmethod
    def _parse(response: Any) -> tuple[AIAnalysis | None, str | None]:
        parsed = getattr(response, "parsed", None)
        try:
            if isinstance(parsed, dict):
                return AIAnalysis.model_validate(parsed), None
            text = getattr(response, "text", None)
        except Exception:  # noqa: BLE001 - .text raises when candidates were blocked
            return None, "blocked_or_empty"
        if not text:
            feedback = getattr(response, "prompt_feedback", None)
            reason = getattr(feedback, "block_reason", None)
            return None, f"blocked:{reason}" if reason else "empty_response"
        cleaned = _FENCE.sub("", text.strip())
        try:
            return AIAnalysis.model_validate_json(cleaned), None
        except ValidationError:
            return None, "schema_validation_failed"

    def _finish(self, status: AIRequestStatus, analysis: AIAnalysis | None, input_type: str, request_ts: str,
                started: float, retries: int, error_code: str | None, response: Any | None) -> AIResult:
        latency = round((time.perf_counter() - started) * 1000, 1)
        usage = getattr(response, "usage_metadata", None) if response is not None else None
        result = AIResult(
            status=status, analysis=analysis, model=self.model, input_type=input_type, latency_ms=latency,
            retries=retries, error_code=error_code, request_ts=request_ts, response_ts=utc_iso(),
            prompt_tokens=getattr(usage, "prompt_token_count", None),
            output_tokens=getattr(usage, "candidates_token_count", None),
            total_tokens=getattr(usage, "total_token_count", None),
        )
        self.last_latency_ms = latency
        if result.ok:
            self.stats["ok"] += 1
        else:
            self.stats["failed"] += 1
            self.last_error = f"{status.value}:{error_code}"
        return result

    async def _log(self, result: AIResult, correlation_id: str, guild_id: int | None,
                   message_id: int | None) -> None:
        a = result.analysis
        await self.audit.ai(
            "ai_analysis",
            level="INFO" if result.ok or result.status is AIRequestStatus.SKIPPED else "WARNING",
            correlation_id=correlation_id, guild_id=guild_id, message_id=message_id,
            provider=PROVIDER, model=result.model or self.model, input_type=result.input_type,
            request_ts=result.request_ts, response_ts=result.response_ts, latency_ms=result.latency_ms,
            classification=a.classification if a else None, category=a.category if a else None,
            confidence=a.confidence if a else None, prompt_tokens=result.prompt_tokens,
            output_tokens=result.output_tokens, total_tokens=result.total_tokens,
            request_status=result.status.value, retry_count=result.retries, error_code=result.error_code,
            cached=result.cached,
        )
        if not result.ok and result.status not in (AIRequestStatus.SKIPPED, AIRequestStatus.DISABLED):
            await self.audit.api("gemini_unavailable_result", level="WARNING", provider=PROVIDER,
                                 status=result.status.value, error_code=result.error_code,
                                 latency_ms=result.latency_ms, retries=result.retries,
                                 correlation_id=correlation_id)


def _result_fields(result: AIResult) -> dict[str, Any]:
    return {name: getattr(result, name) for name in AIResult.__slots__}  # type: ignore[attr-defined]
