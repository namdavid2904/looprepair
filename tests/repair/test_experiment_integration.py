"""Run these tests when the independent Phase 1 experiment files are present."""

import hashlib
import json
from datetime import date
from decimal import Decimal

import pytest

from looprepair.contracts.models import AnalyzeResult, Scenario
from looprepair.repair import (
    EngineSettings,
    Failure,
    MockProvider,
    OpenAIProvider,
    OpenAISettings,
    RepairEngine,
    RepairError,
    RepairInput,
)
from looprepair.repair import openai_provider as transport
from looprepair.repair.provider import CompletionRequest


@pytest.fixture
def combined():
    return (
        pytest.importorskip("looprepair.platform.experiment_budget"),
        pytest.importorskip("looprepair.platform.experiments"),
        pytest.importorskip("looprepair.platform.observations"),
    )


@pytest.fixture
def shared_budget(combined, tmp_path, monkeypatch):
    experiment_budget, experiments, _ = combined
    settings = OpenAISettings()
    model_terms = experiments.ModelSettings.model_validate(
        settings.model_dump(exclude={"context_window_tokens"}),
    )
    as_of = date.today()
    rates = experiment_budget.Rates(
        provider="openai",
        model=settings.model,
        verified_on=as_of,
        valid_through=as_of,
        input_per_million=Decimal("0.15"),
        output_per_million=Decimal("0.60"),
        source="https://developers.openai.com/api/docs/pricing",
    )
    ledger = experiment_budget.Budget(tmp_path / "phase1.sqlite3", model_terms, rates, 250_000)
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-placeholder")
    monkeypatch.setenv("OPENAI_MODEL", settings.model)
    monkeypatch.setattr(transport, "sleep", lambda _: None)
    return settings, ledger


def test_shared_ledger_prevents_duplicate_paid_operation(shared_budget, monkeypatch):
    settings, ledger = shared_budget
    provider = OpenAIProvider(settings, ledger)
    completion = json.dumps(
        {
            "model": settings.model,
            "usage": {"prompt_tokens": 20, "completion_tokens": 5},
            "choices": [{"finish_reason": "stop", "message": {"content": "Three."}}],
        }
    ).encode()
    replies = iter([(429, b'{"error":{"code":"rate_limit_exceeded"}}'), (200, completion)])
    monkeypatch.setattr(provider, "_post", lambda *_: next(replies))
    request = CompletionRequest(
        operation_id="fixture-arithmetic",
        instruction="Answer in words.",
        content="1 + 2",
    )

    answer = provider.complete(request)
    totals = ledger.totals()
    assert totals["reserved_requests"] == answer.usage.requests == 2
    assert totals["reserved_retries"] == answer.usage.retries == 1
    assert totals["known_input_tokens"] == answer.usage.input_tokens == 20
    assert totals["accounted_microdollars"] == answer.usage.estimated_cost_microdollars
    assert totals["held_microdollars"] == 0
    with pytest.raises(RepairError) as duplicate:
        provider.complete(request)
    assert duplicate.value.category == Failure.BUDGET_DENIED


def test_shared_ledger_holds_unconfirmed_reservation_across_clients(shared_budget, monkeypatch):
    settings, ledger = shared_budget
    first, second = OpenAIProvider(settings, ledger), OpenAIProvider(settings, ledger)

    def timeout(*_):
        raise TimeoutError

    monkeypatch.setattr(first, "_post", timeout)
    monkeypatch.setattr(second, "_post", lambda *_: pytest.fail("unexpected I/O"))
    request = CompletionRequest(
        operation_id="first-fixture",
        instruction="Answer in words.",
        content="1 + 2",
    )
    with pytest.raises(RepairError) as timed_out:
        first.complete(request)
    assert timed_out.value.category == Failure.TIMEOUT
    assert (
        timed_out.value.usage.reserved_unresolved_microdollars
        == ledger.totals()["held_microdollars"]
    )
    with pytest.raises(RepairError) as blocked:
        second.complete(request.model_copy(update={"operation_id": "another-fixture"}))
    assert blocked.value.category == Failure.BUDGET_DENIED
    assert ledger.totals()["reserved_requests"] == 1


def test_candidate_usage_and_ablation_attestations_match_experiment_schema(combined, tmp_path):
    _, experiments, observations = combined
    settings = EngineSettings(run_id="benign-combined-fixture")
    provider = MockProvider('{"patched_function":"int sum(int a, int b) { return a + b; }"}')
    adapter = RepairEngine(
        settings,
        provider,
        lambda *_: RepairInput(
            source="int sum(int a, int b) { return a - b; }",
            expected_behavior="Add the two terms.",
        ),
    )
    scenario = Scenario(
        project="toy",
        vul_id="arithmetic-regression",
        bug_json=tmp_path / "toy.json",
        work_dir=tmp_path / "toy",
    )
    candidate = adapter.generate(scenario, AnalyzeResult(ok=True))
    record = observations.CandidateEvidence(
        candidate_id=candidate.metadata["candidate_id"],
        attempt=candidate.attempt,
        patch="artifacts/fixture.patch",
        patch_sha256=hashlib.sha256(candidate.patched_function.encode()).hexdigest(),
        validation="artifacts/fixture-validation.json",
    )
    assert len(record.candidate_id) == 64
    usage = observations.Usage.model_validate(
        {key: candidate.metadata["usage"][key] for key in observations.Usage.model_fields}
    )
    assert usage.actual_model is None and usage.retries == 0
    assert (
        experiments.Features.model_validate(candidate.metadata["requested_features"])
        == (experiments.VARIANTS["without-both"])
    )
    # The suite requires a separate ranking attestation, even when requested off.
    with pytest.raises(ValueError):
        experiments.Features.model_validate(candidate.metadata["effective_features"])
