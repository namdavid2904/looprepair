"""Accounted OpenAI Chat Completions transport with no SDK retry layer."""

from __future__ import annotations

import http.client
import json
import os
from datetime import date
from time import sleep
from typing import Generic, Literal, Protocol, TypeVar

from pydantic import Field, model_validator

from looprepair.repair.provider import (
    MODEL_SNAPSHOT,
    Completion,
    CompletionRequest,
    Failure,
    Identifier,
    Limit,
    ProviderUsage,
    Record,
    RepairError,
)

_MAX_RESPONSE_BYTES = 1024 * 1024
_SNAPSHOT_CONTEXT_WINDOW = 128_000
_SNAPSHOT_MAX_OUTPUT = 16_384
_HTTP_FAILURES = {
    400: Failure.REQUEST_REJECTED,
    401: Failure.CREDENTIAL_INVALID,
    403: Failure.REQUEST_REJECTED,
    404: Failure.MODEL_UNAVAILABLE,
    422: Failure.REQUEST_REJECTED,
    429: Failure.RATE_LIMIT,
}
_PUBLIC_ERROR_CODES = {
    "insufficient_quota",
    "invalid_api_key",
    "model_not_found",
    "rate_limit_exceeded",
    "billing_hard_limit_reached",
    "invalid_request_error",
    "insufficient_permissions",
}
# These specific errors reject the request before model admission. A bare status
# or an unknown error code does not establish this.
_PRE_ADMISSION_REJECTIONS = {
    (400, "model_not_found"),
    (401, "invalid_api_key"),
    (403, "insufficient_permissions"),
    (403, "model_not_found"),
    (404, "model_not_found"),
    (429, "billing_hard_limit_reached"),
    (429, "insufficient_quota"),
    (429, "rate_limit_exceeded"),
}


class OpenAISettings(Record):
    provider: Literal["openai"] = "openai"
    model: Identifier = MODEL_SNAPSHOT
    temperature: float = Field(default=1.0, ge=0, le=2)
    top_p: float = Field(default=1.0, gt=0, le=1)
    max_output_tokens: Limit = 2048
    request_timeout_seconds: Limit = 60
    max_retries: int = Field(default=1, strict=True, ge=0, le=3)
    context_window_tokens: Limit | None = None

    @model_validator(mode="after")
    def validate_limits(self) -> OpenAISettings:
        if self.model == MODEL_SNAPSHOT:
            if self.context_window_tokens not in (None, _SNAPSHOT_CONTEXT_WINDOW):
                raise ValueError("context window must match the pinned model")
            if self.max_output_tokens > _SNAPSHOT_MAX_OUTPUT:
                raise ValueError("output limit exceeds the pinned model's maximum")
        elif self.context_window_tokens is None:
            raise ValueError("an alternate model requires its verified context window")
        if self.max_output_tokens >= self.input_reservation_tokens:
            raise ValueError("output limit must fit inside the context window")
        return self

    @property
    def input_reservation_tokens(self) -> int:
        # Reserve the entire provider context window to cover chat framing as well
        # as supplied text, without depending on a local token-count heuristic.
        return self.context_window_tokens or _SNAPSHOT_CONTEXT_WINDOW


class Reservation(Protocol):
    operation: str
    attempt: int
    max_input_tokens: int
    max_output_tokens: int
    timeout_seconds: int
    reserved_microdollars: int


class PriceEstimate(Protocol):
    def estimate(self, input_tokens: int, output_tokens: int) -> int: ...


ReservationT = TypeVar("ReservationT", bound=Reservation)


class Accounting(Protocol[ReservationT]):
    """Structural subset of the experiment budget ledger in draft PR #3."""

    @property
    def settings(self) -> object: ...

    @property
    def rates(self) -> PriceEstimate: ...

    def reserve(self, operation: str, max_input_tokens: int, *, today: date) -> ReservationT: ...

    def settle(
        self,
        caps: ReservationT,
        *,
        success: bool,
        actual_model: str,
        tokens: tuple[int, int] | None = None,
    ) -> None: ...


class OpenAIProvider(Generic[ReservationT]):
    """Authorization and all cost reservations come from the caller's shared accounting."""

    def __init__(self, settings: OpenAISettings, accounting: Accounting[ReservationT]) -> None:
        terms = settings.model_dump(exclude={"context_window_tokens"})
        budget_terms = getattr(accounting, "settings", None)
        if any(getattr(budget_terms, key, None) != value for key, value in terms.items()):
            raise RepairError(Failure.CONFIGURATION)
        environment_model = os.environ.get("OPENAI_MODEL")
        if environment_model and environment_model != settings.model:
            raise RepairError(Failure.CONFIGURATION)
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise RepairError(Failure.CREDENTIAL_MISSING)
        if not key.isascii() or any(not 33 <= ord(char) <= 126 for char in key):
            raise RepairError(Failure.CREDENTIAL_INVALID)
        self._settings = settings
        self._accounting = accounting
        self._api_key = key

    @property
    def settings(self) -> OpenAISettings:
        return self._settings

    def check_model_access(self) -> str:
        """Verify model metadata for the current credential without generating tokens."""
        try:
            status, raw = self._request(
                "GET",
                f"/v1/models/{self.settings.model}",
                self.settings.request_timeout_seconds,
            )
        except TimeoutError:
            raise RepairError(Failure.TIMEOUT) from None
        except (OSError, http.client.HTTPException):
            raise RepairError(Failure.UNCONFIRMED) from None
        if status != 200:
            raise _http_failure(status, _read_json(raw))
        document = _read_json(raw)
        if document.get("object") != "model" or not isinstance(document.get("id"), str):
            raise RepairError(Failure.UNCONFIRMED, http_status=status)
        if document["id"] != self.settings.model:
            raise RepairError(Failure.MODEL_MISMATCH, http_status=status)
        return self.settings.model

    def complete(self, request: CompletionRequest) -> Completion:
        usage = ProviderUsage(origin="openai", requested_model=self.settings.model)
        if self._api_key in request.instruction or self._api_key in request.content:
            raise RepairError(Failure.INPUT_CONTAINS_CREDENTIAL, usage)
        payload = json.dumps(self._payload(request), ensure_ascii=True).encode("ascii")
        for _ in range(self.settings.max_retries + 1):
            caps = self._reserve(request.operation_id, usage)
            usage = usage.model_copy(
                update={
                    "requests": usage.requests + 1,
                    "retries": usage.retries + int(caps.attempt > 1),
                    "reserved_unresolved_microdollars": caps.reserved_microdollars,
                }
            )
            try:
                status, raw = self._post(payload, caps.timeout_seconds)
            except TimeoutError:
                raise RepairError(Failure.TIMEOUT, usage) from None
            except (OSError, http.client.HTTPException):
                raise RepairError(Failure.UNCONFIRMED, usage) from None
            if status == 200:
                return self._result(raw, caps, usage)
            document = _read_json(raw)
            failure = _http_failure(status, document, usage)
            if failure.category == Failure.UNCONFIRMED:
                raise failure
            retry = (
                status == 429
                and failure.provider_code == "rate_limit_exceeded"
                and caps.attempt <= self.settings.max_retries
            )
            tokens = None
            if "usage" in document:
                tokens = self._reported_tokens(document, caps, usage)
            elif (status, failure.provider_code) in _PRE_ADMISSION_REJECTIONS:
                tokens = (0, 0)
            usage = self._settle(caps, usage, close_operation=not retry, tokens=tokens)
            if not retry:
                raise RepairError(
                    failure.category,
                    usage,
                    http_status=status,
                    provider_code=failure.provider_code,
                )
            sleep(0.25 * 2 ** (caps.attempt - 1))
        raise RepairError(Failure.RATE_LIMIT, usage)

    def _reserve(self, operation: str, usage: ProviderUsage) -> ReservationT:
        upper_bound = self.settings.input_reservation_tokens
        try:
            caps = self._accounting.reserve(operation, upper_bound, today=date.today())
        except Exception:
            raise RepairError(Failure.BUDGET_DENIED, usage) from None
        if (
            caps.operation != operation
            or not 1 <= caps.attempt <= self.settings.max_retries + 1
            or caps.max_input_tokens != upper_bound
            or caps.max_output_tokens != self.settings.max_output_tokens
            or caps.timeout_seconds != self.settings.request_timeout_seconds
            or caps.reserved_microdollars <= 0
        ):
            pending = usage.model_copy(
                update={
                    "reserved_unresolved_microdollars": max(caps.reserved_microdollars, 0),
                }
            )
            # Dispatch has not begun. Release these caps as a failed, zero-token reservation.
            settled = self._settle(caps, pending, close_operation=False, tokens=(0, 0))
            raise RepairError(Failure.CONFIGURATION, settled)
        return caps

    def _settle(
        self,
        caps: ReservationT,
        usage: ProviderUsage,
        *,
        close_operation: bool,
        tokens: tuple[int, int] | None = None,
    ) -> ProviderUsage:
        if tokens is not None:
            usage = usage.model_copy(
                update={
                    "input_tokens": (usage.input_tokens or 0) + tokens[0],
                    "output_tokens": (usage.output_tokens or 0) + tokens[1],
                }
            )
        try:
            cost = caps.reserved_microdollars
            if tokens is not None:
                cost = self._accounting.rates.estimate(*tokens)
                if not 0 <= cost <= caps.reserved_microdollars:
                    raise ValueError("usage estimate exceeds authorization")
            # In the ledger, success closes this operation to further attempts.
            # A confirmed rejection can therefore be terminal without a usable reply.
            self._accounting.settle(
                caps,
                success=close_operation,
                actual_model=self.settings.model,
                tokens=tokens,
            )
        except Exception:
            raise RepairError(Failure.BUDGET_UNRESOLVED, usage) from None
        return usage.model_copy(
            update={
                "estimated_cost_microdollars": usage.estimated_cost_microdollars + cost,
                "reserved_unresolved_microdollars": 0,
            }
        )

    def _result(self, raw: bytes, caps: ReservationT, usage: ProviderUsage) -> Completion:
        document = _read_json(raw)
        model = document.get("model") if document else None
        if isinstance(model, str) and model != self.settings.model:
            raise RepairError(Failure.MODEL_MISMATCH, usage)
        if model != self.settings.model or document.get("service_tier") not in (None, "default"):
            raise RepairError(Failure.UNCONFIRMED, usage)
        tokens = self._reported_tokens(document, caps, usage)
        usage = usage.model_copy(update={"actual_model": model})
        usage = self._settle(
            caps,
            usage,
            close_operation=True,
            tokens=tokens,
        )
        choices = document.get("choices")
        choice = choices[0] if isinstance(choices, list) and len(choices) == 1 else None
        if not isinstance(choice, dict) or choice.get("finish_reason") != "stop":
            raise RepairError(Failure.UNUSABLE_RESPONSE, usage)
        message = choice.get("message")
        text = (
            message.get("content")
            if isinstance(message, dict) and not message.get("refusal")
            else None
        )
        if not isinstance(text, str) or not text.strip() or self._api_key in text:
            raise RepairError(Failure.UNUSABLE_RESPONSE, usage)
        return Completion(text=text, usage=usage)

    def _reported_tokens(
        self, document: dict, caps: ReservationT, usage: ProviderUsage
    ) -> tuple[int, int]:
        if document.get("model") not in (None, self.settings.model):
            raise RepairError(Failure.MODEL_MISMATCH, usage)
        if document.get("service_tier") not in (None, "default"):
            raise RepairError(Failure.UNCONFIRMED, usage)
        counts = document.get("usage")
        if not isinstance(counts, dict):
            raise RepairError(Failure.UNCONFIRMED, usage)
        input_tokens, output_tokens = counts.get("prompt_tokens"), counts.get("completion_tokens")
        if (
            type(input_tokens) is not int
            or type(output_tokens) is not int
            or not 0 <= input_tokens <= caps.max_input_tokens
            or not 0 <= output_tokens <= caps.max_output_tokens
        ):
            raise RepairError(Failure.UNCONFIRMED, usage)
        return input_tokens, output_tokens

    def _payload(self, request: CompletionRequest) -> dict:
        payload = {
            "model": self.settings.model,
            "messages": [
                {"role": "system", "content": request.instruction},
                {"role": "user", "content": request.content},
            ],
            "temperature": self.settings.temperature,
            "top_p": self.settings.top_p,
            "max_completion_tokens": self.settings.max_output_tokens,
            "n": 1,
            "service_tier": "default",
            "store": False,
            "stream": False,
        }
        if request.json_object:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _post(self, payload: bytes, timeout: int) -> tuple[int, bytes]:
        return self._request("POST", "/v1/chat/completions", timeout, payload)

    def _request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        timeout: int,
        payload: bytes | None = None,
    ) -> tuple[int, bytes]:
        connection = http.client.HTTPSConnection("api.openai.com", timeout=timeout)
        connection.set_debuglevel(0)
        try:
            connection.request(
                method,
                path,
                body=payload,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            return response.status, response.read(_MAX_RESPONSE_BYTES + 1)
        finally:
            connection.close()


def _read_json(raw: bytes) -> dict:
    if len(raw) > _MAX_RESPONSE_BYTES:
        return {}
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return result if isinstance(result, dict) else {}


def _http_failure(
    status: int,
    document: dict,
    usage: ProviderUsage | None = None,
) -> RepairError:
    error = document.get("error")
    code = error.get("code") if isinstance(error, dict) else None
    public_code = code if isinstance(code, str) and code in _PUBLIC_ERROR_CODES else None
    category = _HTTP_FAILURES.get(status, Failure.UNCONFIRMED)
    if status in {400, 403} and public_code == "model_not_found":
        category = Failure.MODEL_UNAVAILABLE
    return RepairError(category, usage, http_status=status, provider_code=public_code)
