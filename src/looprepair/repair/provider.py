"""Model-provider contracts and deterministic fixture responses."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MODEL_SNAPSHOT = "gpt-4o-mini-2024-07-18"
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
Limit = Annotated[int, Field(strict=True, gt=0)]
Count = Annotated[int, Field(strict=True, ge=0)]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class Failure(StrEnum):
    CONTEXT_UNAVAILABLE = "source context unavailable"
    FEATURE_UNAVAILABLE = "requested repair feature unavailable"
    INVALID_REFINEMENT = "candidate cannot be refined in this repair attempt"
    ATTEMPT_LIMIT = "repair attempt limit reached"
    INVALID_CANDIDATE = "provider did not return a valid candidate record"
    CONFIGURATION = "provider settings do not match the campaign"
    CREDENTIAL_MISSING = "OPENAI_API_KEY is missing from the environment"
    CREDENTIAL_INVALID = "OpenAI credential is malformed or was rejected"
    INPUT_CONTAINS_CREDENTIAL = "completion input contains the configured credential"
    BUDGET_DENIED = "campaign accounting refused a request reservation"
    BUDGET_UNRESOLVED = "campaign could not reconcile the request reservation"
    RATE_LIMIT = "provider rate limit"
    REQUEST_REJECTED = "provider rejected the request"
    MODEL_UNAVAILABLE = "requested provider model is unavailable to this account"
    MODEL_MISMATCH = "provider returned a different model than requested"
    TIMEOUT = "provider request timed out"
    UNCONFIRMED = "provider request outcome or usage is unconfirmed"
    UNUSABLE_RESPONSE = "provider response did not contain a complete text result"


class ProviderUsage(Record):
    origin: Literal["mock", "openai"]
    requested_model: Identifier
    actual_model: Identifier | None = None
    input_tokens: Count | None = None
    output_tokens: Count | None = None
    requests: Count = 0
    retries: Count = 0
    estimated_cost_microdollars: Count = 0
    reserved_unresolved_microdollars: Count = 0


class RepairError(Exception):
    """A stable failure category with optional accounting, independent of raw provider text."""

    def __init__(
        self,
        category: Failure,
        usage: ProviderUsage | None = None,
        *,
        http_status: int | None = None,
        provider_code: str | None = None,
        attempt: int | None = None,
        operation_id: str | None = None,
    ):
        super().__init__(category.value)
        self.category = category
        self.usage = usage
        self.http_status = http_status
        self.provider_code = provider_code
        self.attempt = attempt
        self.operation_id = operation_id


class CompletionRequest(Record):
    operation_id: Identifier
    instruction: str = Field(min_length=1, max_length=4000)
    content: str = Field(min_length=1, max_length=40000)
    json_object: bool = False


class Completion(Record):
    text: str
    usage: ProviderUsage


class ModelProvider(Protocol):
    def complete(self, request: CompletionRequest) -> Completion:
        """Return text and usage for one logical completion operation."""


class MockProvider:
    """Return a fixed fixture response with no external I/O or billed requests."""

    def __init__(self, response: str, *, model: str = MODEL_SNAPSHOT) -> None:
        self._replies = [response]
        self._model = model

    def complete(self, request: CompletionRequest) -> Completion:
        return Completion(
            text=self._replies[0],
            usage=ProviderUsage(
                origin="mock",
                requested_model=self._model,
                input_tokens=0,
                output_tokens=0,
            ),
        )


class QueueMockProvider:
    """Return queued fixture responses in order (predict then generate)."""

    def __init__(self, responses: list[str], *, model: str = MODEL_SNAPSHOT) -> None:
        if not responses:
            raise ValueError("QueueMockProvider requires at least one response")
        self._replies = list(responses)
        self._model = model
        self.calls: list[CompletionRequest] = []

    def complete(self, request: CompletionRequest) -> Completion:
        self.calls.append(request)
        if not self._replies:
            raise RepairError(Failure.UNUSABLE_RESPONSE)
        text = self._replies.pop(0)
        return Completion(
            text=text,
            usage=ProviderUsage(
                origin="mock",
                requested_model=self._model,
                input_tokens=0,
                output_tokens=0,
            ),
        )
