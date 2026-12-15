"""Exercise the network and accounting boundaries without a real OpenAI call."""

import json
from dataclasses import dataclass
from datetime import date

import pytest
from pydantic import ValidationError

from looprepair.repair import Failure, OpenAIProvider, OpenAISettings, RepairError
from looprepair.repair import openai_provider as transport
from looprepair.repair.provider import MODEL_SNAPSHOT, CompletionRequest

_TEST_CREDENTIAL = "unit-test-placeholder"


@dataclass
class Caps:
    operation: str
    attempt: int = 1
    max_input_tokens: int = 128_000
    max_output_tokens: int = 40
    timeout_seconds: int = 4
    reserved_microdollars: int = 20_000


class AccountingStub:
    def __init__(self, settings: OpenAISettings) -> None:
        self.settings = settings
        self.reservations: list[Caps] = []
        self.settlements: list[tuple[Caps, bool, str, tuple[int, int] | None]] = []
        self.rates = self
        self.exhausted = False

    def estimate(self, input_tokens: int, output_tokens: int) -> int:
        return input_tokens + output_tokens

    def reserve(self, operation: str, max_input_tokens: int, *, today: date) -> Caps:
        assert isinstance(today, date)
        if self.exhausted:
            raise ValueError("private ledger detail")
        if len(self.reservations) != len(self.settlements):
            raise ValueError("an unresolved request is already reserved")
        result = Caps(
            operation,
            sum(caps.operation == operation for caps in self.reservations) + 1,
            max_input_tokens,
            self.settings.max_output_tokens,
            self.settings.request_timeout_seconds,
        )
        self.reservations.append(result)
        return result

    def settle(
        self,
        caps: Caps,
        *,
        success: bool,
        actual_model: str,
        tokens: tuple[int, int] | None = None,
    ) -> None:
        assert len(self.reservations) == len(self.settlements) + 1
        assert caps is self.reservations[-1]
        self.settlements.append((caps, success, actual_model, tokens))


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", _TEST_CREDENTIAL)
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    monkeypatch.setattr(transport, "sleep", lambda _: None)

    def prohibit_real_io(*args, **kwargs):
        pytest.fail("Test must replace the HTTP connection or the transport method.")

    monkeypatch.setattr(transport.http.client, "HTTPSConnection", prohibit_real_io)


@pytest.fixture
def accounting():
    return AccountingStub(OpenAISettings(max_output_tokens=40, request_timeout_seconds=4))


@pytest.fixture
def provider(accounting):
    return OpenAIProvider(accounting.settings, accounting)


@pytest.fixture
def completion_request():
    return CompletionRequest(
        operation_id="unit-test-completion",
        instruction="Return a JSON object.",
        content="Return the sum of one and two.",
        json_object=True,
    )


def _reply(*, model=MODEL_SNAPSHOT, status="stop", input_tokens=12, output_tokens=4):
    return json.dumps(
        {
            "model": model,
            "service_tier": "default",
            "usage": {"prompt_tokens": input_tokens, "completion_tokens": output_tokens},
            "choices": [{"finish_reason": status, "message": {"content": '{"sum":3}'}}],
        }
    ).encode()


def test_init_preserves_exact_model_settings(accounting, monkeypatch):
    monkeypatch.setenv("OPENAI_MODEL", "different-snapshot-placeholder")
    with pytest.raises(RepairError) as mismatch:
        OpenAIProvider(accounting.settings, accounting)
    assert mismatch.value.category == Failure.CONFIGURATION
    assert "different-snapshot-placeholder" not in str(mismatch.value)
    monkeypatch.setenv("OPENAI_MODEL", MODEL_SNAPSHOT)
    with pytest.raises(RepairError) as bad_terms:
        OpenAIProvider(OpenAISettings(max_retries=0), accounting)
    assert bad_terms.value.category == Failure.CONFIGURATION
    assert not accounting.reservations


@pytest.mark.parametrize(
    "key,category", [(None, Failure.CREDENTIAL_MISSING), ("two words", Failure.CREDENTIAL_INVALID)]
)
def test_missing_or_malformed_credentials(accounting, monkeypatch, key, category):
    if key is None:
        monkeypatch.delenv("OPENAI_API_KEY")
    else:
        monkeypatch.setenv("OPENAI_API_KEY", key)
    with pytest.raises(RepairError) as error:
        OpenAIProvider(accounting.settings, accounting)
    assert error.value.category == category
    assert not accounting.reservations


@pytest.mark.parametrize(
    "config",
    [
        {"max_output_tokens": 16385},
        {"context_window_tokens": 120000},
        {"model": "alternate-snapshot"},
        {"request_timeout_seconds": 0},
        {"max_retries": 4},
    ],
)
def test_config_validation(config):
    with pytest.raises(ValidationError):
        OpenAISettings.model_validate(config)


def test_alternate_model_requires_documented_window():
    config = OpenAISettings(model="alternate-snapshot", context_window_tokens=64000)
    assert config.model == "alternate-snapshot" and config.input_reservation_tokens == 64000


def test_check_model_access_uses_get_and_preserves_budget(provider, accounting, monkeypatch):
    def exchange(method, path, timeout, payload=None):
        assert (method, path, timeout) == ("GET", f"/v1/models/{MODEL_SNAPSHOT}", 4)
        assert payload is None
        return 200, json.dumps({"id": MODEL_SNAPSHOT, "object": "model"}).encode()

    monkeypatch.setattr(provider, "_request", exchange)
    assert provider.check_model_access() == MODEL_SNAPSHOT
    assert not accounting.reservations and not accounting.settlements


@pytest.mark.parametrize(
    "status, response, category, public_code",
    [
        (
            401,
            {"error": {"code": "invalid_api_key"}},
            Failure.CREDENTIAL_INVALID,
            "invalid_api_key",
        ),
        (403, {"error": {"code": "model_not_found"}}, Failure.MODEL_UNAVAILABLE, "model_not_found"),
        (404, {"error": {"code": _TEST_CREDENTIAL}}, Failure.MODEL_UNAVAILABLE, None),
        (200, {"id": "other-model", "object": "model"}, Failure.MODEL_MISMATCH, None),
        (200, {"id": MODEL_SNAPSHOT}, Failure.UNCONFIRMED, None),
    ],
)
def test_check_model_access_reports_safe_diagnostics(
    provider,
    accounting,
    monkeypatch,
    status,
    response,
    category,
    public_code,
):
    monkeypatch.setattr(provider, "_request", lambda *_: (status, json.dumps(response).encode()))
    with pytest.raises(RepairError) as caught:
        provider.check_model_access()
    error = caught.value
    assert (error.category, error.http_status, error.provider_code) == (
        category,
        status,
        public_code,
    )
    assert error.usage is None and not accounting.reservations
    assert _TEST_CREDENTIAL not in str(error)


def test_post_uses_reserved_terms_and_accounts_reported_usage(
    provider,
    accounting,
    completion_request,
    monkeypatch,
):
    calls = []

    class Connection:
        def __init__(self, host, *, timeout):
            assert host == "api.openai.com" and timeout == 4
            assert len(accounting.reservations) == 1

        def set_debuglevel(self, level):
            assert level == 0

        def request(self, method, path, *, body, headers):
            assert method == "POST" and path == "/v1/chat/completions"
            assert headers["Authorization"] == f"Bearer {_TEST_CREDENTIAL}"
            assert _TEST_CREDENTIAL.encode() not in body
            calls.append(json.loads(body))

        def getresponse(self):
            return self

        status = 200

        def read(self, limit):
            assert limit == transport._MAX_RESPONSE_BYTES + 1
            return _reply()

        def close(self):
            calls.append("closed")

    monkeypatch.setattr(transport.http.client, "HTTPSConnection", Connection)
    reply = provider.complete(completion_request)
    payload, closed = calls
    assert closed == "closed"
    assert payload["model"] == MODEL_SNAPSHOT
    assert payload["max_completion_tokens"] == 40
    assert payload["service_tier"] == "default"
    assert payload["store"] is False and payload["stream"] is False
    assert payload["n"] == 1 and "tools" not in payload
    assert payload["response_format"] == {"type": "json_object"}
    assert reply.text == '{"sum":3}'
    assert (reply.usage.requests, reply.usage.retries) == (1, 0)
    assert (reply.usage.input_tokens, reply.usage.output_tokens) == (12, 4)
    assert reply.usage.actual_model == MODEL_SNAPSHOT
    assert reply.usage.estimated_cost_microdollars == 16
    assert accounting.settlements[0][1:] == (True, MODEL_SNAPSHOT, (12, 4))


def test_credential_in_content_is_rejected_before_reserving(
    provider,
    accounting,
    completion_request,
):
    request = completion_request.model_copy(update={"content": f"Marker {_TEST_CREDENTIAL}"})
    with pytest.raises(RepairError) as error:
        provider.complete(request)
    assert error.value.category == Failure.INPUT_CONTAINS_CREDENTIAL
    assert _TEST_CREDENTIAL not in str(error.value)
    assert not accounting.reservations


def test_budget_exhaustion_never_dispatches(provider, accounting, completion_request):
    accounting.exhausted = True
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == Failure.BUDGET_DENIED
    assert "private ledger detail" not in str(error.value)
    assert error.value.usage.requests == 0
    assert not accounting.reservations


@pytest.mark.parametrize("settlement_succeeds", [True, False])
def test_unused_reservation_on_disagreement_with_reserved_caps(
    provider,
    accounting,
    completion_request,
    monkeypatch,
    settlement_succeeds,
):
    reserve = accounting.reserve

    def wrong_timeout(operation, max_input_tokens, *, today):
        caps = reserve(operation, max_input_tokens, today=today)
        if operation == completion_request.operation_id:
            caps.timeout_seconds -= 1
        return caps

    def report_settlement_failure(*args, **kwargs):
        raise ValueError("ledger unavailable")

    dispatch_timeouts = []

    def exchange(_payload, timeout):
        dispatch_timeouts.append(timeout)
        return 200, _reply()

    monkeypatch.setattr(accounting, "reserve", wrong_timeout)
    monkeypatch.setattr(provider, "_post", exchange)
    if not settlement_succeeds:
        monkeypatch.setattr(accounting, "settle", report_settlement_failure)
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert not dispatch_timeouts
    assert error.value.usage.requests == 0
    assert error.value.usage.actual_model is None
    assert error.value.usage.estimated_cost_microdollars == 0
    next_request = completion_request.model_copy(update={"operation_id": "another-operation"})
    if settlement_succeeds:
        assert error.value.category == Failure.CONFIGURATION
        assert error.value.usage.reserved_unresolved_microdollars == 0
        assert accounting.settlements == [
            (accounting.reservations[0], False, MODEL_SNAPSHOT, (0, 0))
        ]
        assert provider.complete(next_request).usage.estimated_cost_microdollars == 16
        assert dispatch_timeouts == [accounting.settings.request_timeout_seconds]
    else:
        assert error.value.category == Failure.BUDGET_UNRESOLVED
        assert error.value.usage.reserved_unresolved_microdollars == 20_000
        assert not accounting.settlements
        with pytest.raises(RepairError) as blocked:
            provider.complete(next_request)
        assert blocked.value.category == Failure.BUDGET_DENIED
        assert not dispatch_timeouts


def test_retry_requires_another_reservation(provider, accounting, completion_request, monkeypatch):
    responses = iter(
        [
            (429, b'{"error":{"code":"rate_limit_exceeded"}}'),
            (200, _reply()),
        ]
    )

    def exchange(_payload, _timeout):
        assert len(accounting.reservations) == len(accounting.settlements) + 1
        return next(responses)

    monkeypatch.setattr(provider, "_post", exchange)
    reply = provider.complete(completion_request)
    assert [settled[1] for settled in accounting.settlements] == [False, True]
    assert reply.usage.requests == 2 and reply.usage.retries == 1
    assert reply.usage.estimated_cost_microdollars == 16


def test_rate_limit_retries_are_bounded(provider, accounting, completion_request, monkeypatch):
    monkeypatch.setattr(
        provider, "_post", lambda *_: (429, b'{"error":{"code":"rate_limit_exceeded"}}')
    )
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == Failure.RATE_LIMIT
    assert error.value.usage.requests == 2
    assert len(accounting.reservations) == 2
    assert [settled[1] for settled in accounting.settlements] == [False, True]


@pytest.mark.parametrize(
    "status,body,category",
    [
        (401, {"error": {"message": _TEST_CREDENTIAL}}, Failure.CREDENTIAL_INVALID),
        (403, {"error": {"message": "permission"}}, Failure.REQUEST_REJECTED),
        (404, {"error": {"message": "model"}}, Failure.MODEL_UNAVAILABLE),
        (429, {"error": {"code": "insufficient_quota"}}, Failure.RATE_LIMIT),
    ],
)
def test_terminal_rejections_are_settled_and_redacted(
    provider,
    accounting,
    completion_request,
    monkeypatch,
    status,
    body,
    category,
):
    monkeypatch.setattr(provider, "_post", lambda *_: (status, json.dumps(body).encode()))
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == category
    assert error.value.http_status == status
    if status == 429:
        assert error.value.provider_code == "insufficient_quota"
    assert error.value.usage.requests == 1
    assert error.value.usage.actual_model is None
    cost = 0 if status == 429 else 20_000
    tokens = (0, 0) if status == 429 else None
    assert error.value.usage.estimated_cost_microdollars == cost
    assert accounting.settlements[0][1:] == (True, MODEL_SNAPSHOT, tokens)
    assert _TEST_CREDENTIAL not in str(error.value)


@pytest.mark.parametrize(
    "status,body,category",
    [
        (500, b'{"error":{"message":"server error"}}', Failure.UNCONFIRMED),
        (302, b"redirect", Failure.UNCONFIRMED),
        (200, b"invalid JSON", Failure.UNCONFIRMED),
        (200, _reply(model="unexpected"), Failure.MODEL_MISMATCH),
        (200, _reply(output_tokens=41), Failure.UNCONFIRMED),
        (200, _reply(input_tokens=True), Failure.UNCONFIRMED),
    ],
)
def test_ambiguous_results_leave_reservation_pending(
    provider,
    accounting,
    completion_request,
    monkeypatch,
    status,
    body,
    category,
):
    monkeypatch.setattr(provider, "_post", lambda *_: (status, body))
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == category
    assert error.value.usage.reserved_unresolved_microdollars == 20_000
    assert len(accounting.reservations) == 1
    assert not accounting.settlements


@pytest.mark.parametrize(
    "exception,category",
    [
        (TimeoutError(_TEST_CREDENTIAL), Failure.TIMEOUT),
        (ConnectionError(_TEST_CREDENTIAL), Failure.UNCONFIRMED),
    ],
)
def test_transport_errors_never_retry_without_terminal_receipt(
    provider,
    accounting,
    completion_request,
    monkeypatch,
    exception,
    category,
):
    def fail(*_):
        raise exception

    monkeypatch.setattr(provider, "_post", fail)
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == category
    assert error.value.usage.requests == 1
    assert error.value.usage.reserved_unresolved_microdollars == 20_000
    assert not accounting.settlements
    assert _TEST_CREDENTIAL not in str(error.value)


def test_truncated_response_is_charged_once(provider, accounting, completion_request, monkeypatch):
    monkeypatch.setattr(provider, "_post", lambda *_: (200, _reply(status="length")))
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == Failure.UNUSABLE_RESPONSE
    assert error.value.usage.output_tokens == 4
    assert accounting.settlements[0][1:] == (True, MODEL_SNAPSHOT, (12, 4))


def test_reported_rejection_usage_overrides_pre_admission_estimate(
    provider,
    accounting,
    completion_request,
    monkeypatch,
):
    replies = iter(
        [
            (
                429,
                b'{"error":{"code":"rate_limit_exceeded"},'
                b'"usage":{"prompt_tokens":10,"completion_tokens":2}}',
            ),
            (200, _reply()),
        ]
    )
    monkeypatch.setattr(provider, "_post", lambda *_: next(replies))
    reply = provider.complete(completion_request)
    assert (reply.usage.input_tokens, reply.usage.output_tokens) == (22, 6)
    assert reply.usage.estimated_cost_microdollars == 28
    assert [line[3] for line in accounting.settlements] == [(10, 2), (12, 4)]


@pytest.mark.parametrize(
    "body",
    [
        b'{"error":{"code":"invalid_api_key"},"usage":{"prompt_tokens":-1,"completion_tokens":0}}',
        b'{"error":{"code":"invalid_api_key"},"usage":null}',
    ],
)
def test_invalid_rejection_usage_holds_reservation(
    provider,
    accounting,
    completion_request,
    monkeypatch,
    body,
):
    monkeypatch.setattr(provider, "_post", lambda *_: (401, body))
    with pytest.raises(RepairError) as error:
        provider.complete(completion_request)
    assert error.value.category == Failure.UNCONFIRMED
    assert error.value.usage.reserved_unresolved_microdollars == 20_000
    assert not accounting.settlements
