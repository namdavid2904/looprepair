"""Use harmless arithmetic regressions to exercise the repair boundary."""

import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from pydantic import ValidationError

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    Scenario,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.repair import (
    EngineSettings,
    Failure,
    Features,
    MockProvider,
    RepairAdapter,
    RepairEngine,
    RepairError,
    RepairInput,
)
from looprepair.repair.provider import Completion, CompletionRequest

_SOURCE = "int total(int a, int b) {\n    return a - b;\n}"
_PATCH = "int total(int a, int b) {\n    return a + b;\n}"


@dataclass
class RecordingProvider:
    calls: list[CompletionRequest] = field(default_factory=list)
    provider: MockProvider = field(
        default_factory=lambda: MockProvider(json.dumps({"patched_function": _PATCH}))
    )

    def complete(self, request: CompletionRequest) -> Completion:
        self.calls.append(request)
        return self.provider.complete(request)


@pytest.fixture
def scenario(tmp_path: Path) -> Scenario:
    return Scenario(
        project="example",
        vul_id="arithmetic-regression",
        bug_json=tmp_path / "never-read-benchmark.json",
        work_dir=tmp_path / "sample",
    )


@pytest.fixture
def provider() -> RecordingProvider:
    return RecordingProvider()


def approved(project: str, case_id: str) -> RepairInput | None:
    if (project, case_id) != ("example", "arithmetic-regression"):
        return None
    return RepairInput(
        source=_SOURCE,
        expected_behavior="Return the sum of both inputs.",
        first_line=8,
        source_file="src/total.c",
    )


def test_repair_protocol_and_candidate_serialization(scenario, provider):
    def generate(adapter: RepairAdapter) -> Candidate:
        return adapter.generate(
            scenario,
            AnalyzeResult(
                ok=True,
                taint_path=Path("path-must-not-leave-lab"),
                localization_path=Path("path-must-not-leave-lab"),
                metadata={"developer_fix": "private-marker"},
            ),
        )

    adapter = RepairEngine(EngineSettings(run_id="campaign-smoke"), provider, approved)
    candidate = generate(adapter)
    assert Candidate.model_validate_json(candidate.model_dump_json()) == candidate
    assert candidate.patched_function == _PATCH
    assert (candidate.start_line, candidate.end_line, candidate.attempt) == (8, 10, 1)
    assert len(candidate.metadata["candidate_id"]) == 64
    assert candidate.metadata["phase"] == "generate"
    assert candidate.metadata["repair_run_id"] == "campaign-smoke"
    assert candidate.metadata["file"] == "src/total.c"
    assert candidate.metadata["usage"]["origin"] == "mock"
    assert candidate.metadata["usage"]["requests"] == 0
    assert candidate.metadata["usage"]["actual_model"] is None
    request = provider.calls[0]
    assert request.operation_id == candidate.metadata["operation_id"]
    assert json.loads(request.content) == {
        "source": _SOURCE,
        "expected_behavior": "Return the sum of both inputs.",
    }
    assert "private-marker" not in request.model_dump_json()
    assert "path-must-not-leave-lab" not in request.model_dump_json()
    assert "src/total.c" not in request.model_dump_json()
    assert generate(adapter) == candidate


def test_refine_uses_only_normalized_validation_feedback(scenario, provider):
    engine = RepairEngine(EngineSettings(run_id="example"), provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    result = engine.refine(
        scenario,
        AnalyzeResult(ok=True),
        first,
        ValidateResult(
            outcome=ValidateOutcome.COMPILE_FAIL,
            message="private diagnostic marker",
            metadata={"artifact": "private artifact marker"},
        ),
    )
    content = json.loads(provider.calls[-1].content)
    assert content["previous_candidate"] == _PATCH
    assert content["validation_summary"] == "The previous candidate failed compilation."
    assert "private" not in provider.calls[-1].content
    assert result.attempt == 2
    assert result.metadata["phase"] == "refine"
    assert result.metadata["operation_id"] != first.metadata["operation_id"]


@pytest.mark.parametrize(
    "outcome",
    [
        ValidateOutcome.ACCEPT,
        ValidateOutcome.TIMEOUT,
        ValidateOutcome.ERROR,
    ],
)
def test_reject_refinement_after_terminal_validation(scenario, provider, outcome):
    engine = RepairEngine(EngineSettings(run_id="example"), provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    with pytest.raises(RepairError) as error:
        engine.refine(scenario, AnalyzeResult(ok=True), first, ValidateResult(outcome=outcome))
    assert error.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


def test_attempt_limit_and_candidate_lineage(scenario, provider):
    engine = RepairEngine(EngineSettings(run_id="example", max_attempts=1), provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    failed = ValidateResult(outcome=ValidateOutcome.STILL_CRASHES)
    with pytest.raises(RepairError) as capped:
        engine.refine(scenario, AnalyzeResult(ok=True), first, failed)
    assert capped.value.category == Failure.ATTEMPT_LIMIT
    other = RepairEngine(EngineSettings(run_id="other-case-slot"), provider, approved)
    with pytest.raises(RepairError) as mismatch:
        other.refine(scenario, AnalyzeResult(ok=True), first, failed)
    assert mismatch.value.category == Failure.INVALID_REFINEMENT
    tampered = first.model_copy(update={"patched_function": _SOURCE})
    with pytest.raises(RepairError) as edited:
        engine.refine(scenario, AnalyzeResult(ok=True), tampered, failed)
    assert edited.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


def test_refinement_rejects_changed_approved_context(scenario, provider):
    settings = EngineSettings(run_id="approved-context")
    engine = RepairEngine(settings, provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    modified = RepairEngine(
        settings,
        provider,
        lambda *_: RepairInput(
            source=_SOURCE, expected_behavior="Use the sample inputs without rounding."
        ),
    )
    with pytest.raises(RepairError) as error:
        modified.refine(
            scenario,
            AnalyzeResult(ok=True),
            first,
            ValidateResult(outcome=ValidateOutcome.STILL_CRASHES),
        )
    assert error.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


@pytest.mark.parametrize(
    "location, ranking", [(True, True), (False, True), (True, False), (False, False)]
)
def test_requested_and_effective_flags_are_distinct(scenario, provider, location, ranking):
    engine = RepairEngine(
        EngineSettings(
            run_id="ablation",
            features=Features(location_prediction=location, trace_ranking=ranking),
        ),
        provider,
        approved,
    )
    if location:
        with pytest.raises(RepairError) as unsupported:
            engine.generate(scenario, AnalyzeResult(ok=True))
        assert unsupported.value.category == Failure.FEATURE_UNAVAILABLE
        assert not provider.calls
    else:
        candidate = engine.generate(scenario, AnalyzeResult(ok=True))
        assert candidate.metadata["requested_features"] == {
            "location_prediction": False,
            "trace_ranking": ranking,
        }
        assert candidate.metadata["effective_features"] == {
            "location_prediction": False,
            "trace_ranking": None,
        }


def test_missing_context_has_no_provider_side_effect(scenario, provider):
    engine = RepairEngine(EngineSettings(run_id="gap"), provider, approved)
    for context, analysis in (
        (scenario, AnalyzeResult(ok=False, skip_reason="private marker")),
        (scenario.model_copy(update={"vul_id": "unknown"}), AnalyzeResult(ok=True)),
    ):
        with pytest.raises(RepairError) as error:
            engine.generate(context, analysis)
        assert error.value.category == Failure.CONTEXT_UNAVAILABLE
        assert "private marker" not in str(error.value)
    assert not provider.calls


def test_resolver_failure_does_not_disclose_diagnostics(scenario, provider):
    def unavailable(*_):
        raise OSError("private resolver detail")

    engine = RepairEngine(EngineSettings(run_id="failed-resolution"), provider, unavailable)
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True))
    assert error.value.category == Failure.CONTEXT_UNAVAILABLE
    assert "private resolver detail" not in str(error.value)
    assert not provider.calls


@pytest.mark.parametrize(
    "response",
    [
        "not a completion object",
        '{"patched_function":"  "}',
        '{"patched_function":"```code```"}',
        '{"patched_function":"int example() {}", "unexpected":"raw marker"}',
    ],
)
def test_malformed_candidate_is_redacted(scenario, response):
    engine = RepairEngine(EngineSettings(run_id="bad-output"), MockProvider(response), approved)
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True))
    assert error.value.category == Failure.INVALID_CANDIDATE
    assert error.value.usage is not None and error.value.usage.requests == 0
    assert response not in str(error.value)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"run_id": "../unsafe"},
        {"run_id": "test", "max_attempts": 0},
        {"run_id": "test", "features": {"location_prediction": "true"}},
        {"run_id": "test", "unknown": "value"},
    ],
)
def test_invalid_engine_config(kwargs):
    with pytest.raises(ValidationError):
        EngineSettings.model_validate(kwargs)


@pytest.mark.parametrize("path", ["/absolute.c", "src/../parent.c"])
def test_approved_source_file_stays_relative(path):
    with pytest.raises(ValidationError):
        RepairInput(source=_SOURCE, expected_behavior="Add the operands.", source_file=path)
