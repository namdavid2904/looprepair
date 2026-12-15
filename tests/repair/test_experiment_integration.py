"""Run these tests when the independent Phase 1 experiment files are present."""

import hashlib
import json
from contextlib import closing
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from looprepair.contracts.models import AnalyzeResult, RunReport, Scenario, ValidateOutcome
from looprepair.control.artifacts import ArtifactStore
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
    settings = EngineSettings()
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
        run_id="repair-fixture",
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


def test_validation_artifact_store_uses_candidate_evidence_contract(combined, tmp_path):
    artifact_module = pytest.importorskip("looprepair.validation.artifacts")
    campaign_module = pytest.importorskip("looprepair.platform.campaign")
    _, experiments, observations = combined
    adapter = RepairEngine(
        EngineSettings(),
        MockProvider('{"patched_function":"int sum(int a, int b) { return a + b; }"}'),
        lambda *_: RepairInput(
            source="int sum(int a, int b) { return a - b; }",
            expected_behavior="Return the total.",
            first_line=4,
            source_file="src/sum.c",
        ),
    )
    scenario = Scenario(
        project="toy",
        run_id="repair-fixture",
        vul_id="addition",
        bug_json=tmp_path / "unused.json",
        work_dir=tmp_path,
    )
    candidate = adapter.generate(scenario, AnalyzeResult(ok=True))
    candidate_id = candidate.metadata["candidate_id"]
    assert candidate.metadata["file"] == "src/sum.c"
    assert (candidate.start_line, candidate.end_line) == (4, 4)

    store = artifact_module.ValidationArtifacts(tmp_path / "runs")
    checkpoints = ArtifactStore(store.root)
    checkpoints.save_candidate(scenario.project, scenario.vul_id, scenario.run_id, candidate)
    assert (
        checkpoints.load_candidate(
            scenario.project,
            scenario.vul_id,
            scenario.run_id,
            candidate.attempt,
        )
        == candidate
    )
    directory = store.candidate_dir(
        scenario.project,
        scenario.vul_id,
        scenario.run_id,
        candidate.attempt,
        candidate_id,
    )
    patch_path = directory / "patch.diff"
    patch = store.write_text(patch_path, candidate.patched_function + "\n")
    validation_path = directory / "validation.json"
    fields = {
        "candidate_id": candidate_id,
        "attempt": candidate.attempt,
        "patch": patch,
        "patch_sha256": hashlib.sha256(patch_path.read_bytes()).hexdigest(),
        "validation": store.ref(validation_path),
    }
    store.write_json(validation_path, fields)
    evidence = observations.CandidateEvidence.model_validate(store.read_json(validation_path))
    assert evidence.candidate_id == candidate_id
    assert evidence.patch == patch_path.relative_to(store.root).as_posix()

    plan = experiments.load_plan(
        Path("experiments/phase1.toml"),
        "artifact-fixture",
        "a" * 40,
    )
    request_model = OpenAISettings.model_validate(plan.conditions.model.model_dump())
    assert request_model.model == candidate.metadata["usage"]["requested_model"]
    # Simulate only attestations from the hypothetical validation and ranking producers.
    item = experiments.WorkItem(
        experiment=experiments.Experiment.ABLATION,
        case=experiments.Case(project=scenario.project, case_id=scenario.vul_id),
        runner="team",
        arm="without-both",
        features=experiments.VARIANTS["without-both"],
    )
    plan = plan.model_copy(update={"work": (item,)})
    observation = observations.Observation(
        slot=item.key,
        source_run_id=scenario.run_id,
        origin="mock",
        git_commit=plan.git_commit,
        runner="team",
        conditions=plan.conditions,
        effective_features=item.features,
        report=RunReport(
            schema_version="2",
            run_id=scenario.run_id,
            experiment_id=plan.run_id,
            model_name=request_model.model,
            analysis_cache_hit=False,
            project=scenario.project,
            vul_id=scenario.vul_id,
            attempts=candidate.attempt,
            plausible=True,
            final_outcome=ValidateOutcome.ACCEPT,
            llm_calls=0,
            wall_clock_seconds=0.25,
        ),
        timing_scope="case-excluding-setup",
        baseline_crash_confirmed=True,
        all_original_povs_passed=True,
        artifacts=(evidence.validation,),
        candidates=(evidence,),
        candidate_list_complete=True,
        usage=observations.Usage.model_validate(
            {field: candidate.metadata["usage"][field] for field in observations.Usage.model_fields}
        ),
    )
    observations.check_observation(plan, item, observation, "mock")
    with closing(
        campaign_module.Campaign(tmp_path / "campaign.sqlite3", plan, experiments.Mode.MOCK)
    ) as campaign:
        assert campaign.record(item, observation)
        assert campaign.observations()[item.key] == observation
    checkpoints.save_report(scenario.project, scenario.vul_id, scenario.run_id, observation.report)
    restored = checkpoints.load_report(scenario.project, scenario.vul_id, scenario.run_id)
    assert restored.run_id == candidate.metadata["scenario_run_id"]
    assert restored.experiment_id == plan.run_id
    assert observation.elapsed == 0.25
    assert observation.llm_calls == 0
    with pytest.raises(ValueError, match="origin"):
        observations.check_observation(plan, item, observation, "recorded")


def test_paid_malformed_candidate_can_advance_after_resume(shared_budget, tmp_path, monkeypatch):
    settings, ledger = shared_budget
    ready = AnalyzeResult(ok=True)
    scenario = Scenario(
        project="toy",
        vul_id="sum",
        run_id="fixture-repair",
        bug_json=tmp_path / "unused.json",
        work_dir=tmp_path,
    )

    def make_engine(response):
        provider = OpenAIProvider(settings, ledger)
        data = json.dumps(
            {
                "model": settings.model,
                "usage": {"prompt_tokens": 15, "completion_tokens": 5},
                "choices": [{"finish_reason": "stop", "message": {"content": response}}],
            }
        ).encode()
        monkeypatch.setattr(provider, "_post", lambda *_: (200, data))
        return RepairEngine(
            EngineSettings(max_attempts=2),
            provider,
            lambda *_: RepairInput(
                source="int sum(int a, int b) { return a - b; }",
                expected_behavior="Add the terms.",
                first_line=1,
                source_file="src/sum.c",
            ),
        )

    first = make_engine("invalid candidate schema")
    with pytest.raises(RepairError) as malformed:
        first.generate(scenario, ready)
    receipt = malformed.value
    assert receipt.category == Failure.INVALID_CANDIDATE
    assert receipt.attempt == 1 and receipt.usage.requests == 1
    assert receipt.usage.estimated_cost_microdollars > 0

    resumed = make_engine('{"patched_function":"int sum(int a, int b) { return a + b; }"}')
    with pytest.raises(RepairError) as duplicate:
        resumed.generate(scenario, ready, attempt=receipt.attempt)
    assert duplicate.value.category == Failure.BUDGET_DENIED
    assert duplicate.value.operation_id == receipt.operation_id
    assert ledger.totals()["reserved_requests"] == 1
    candidate = resumed.generate(scenario, ready, attempt=receipt.attempt + 1)
    assert candidate.attempt == 2
    assert candidate.metadata["operation_id"] != receipt.operation_id
    totals = ledger.totals()
    assert totals["reserved_requests"] == 2
    assert totals["known_input_tokens"] == 30
    assert totals["held_microdollars"] == 0
    with pytest.raises(RepairError) as limit:
        resumed.generate(scenario, ready, attempt=3)
    assert limit.value.category == Failure.ATTEMPT_LIMIT
