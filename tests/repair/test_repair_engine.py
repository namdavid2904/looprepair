"""Use harmless arithmetic regressions to exercise the repair boundary."""

import json
from dataclasses import dataclass, field
from inspect import Parameter, signature
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from pydantic import ValidationError

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    Scenario,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.control.artifacts import ArtifactStore
from looprepair.control.config import Settings
from looprepair.control.orchestrator import Orchestrator
from looprepair.lab.base import LabAdapter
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
        run_id="repair-fixture",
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

    adapter = RepairEngine(EngineSettings(), provider, approved)
    candidate = generate(adapter)
    assert Candidate.model_validate_json(candidate.model_dump_json()) == candidate
    assert candidate.patched_function == _PATCH
    assert (candidate.start_line, candidate.end_line, candidate.attempt) == (8, 10, 1)
    assert len(candidate.metadata["candidate_id"]) == 64
    assert candidate.metadata["phase"] == "generate"
    assert candidate.metadata["scenario_run_id"] == scenario.run_id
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


@pytest.mark.parametrize(
    "guide",
    [GuideSignals(), GuideSignals(sink="private guide marker", taint_summary="private summary")],
)
def test_refine_uses_only_normalized_validation_feedback(scenario, provider, guide):
    engine = RepairEngine(EngineSettings(), provider, approved)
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
        guide,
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
    engine = RepairEngine(EngineSettings(), provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    with pytest.raises(RepairError) as error:
        engine.refine(
            scenario, AnalyzeResult(ok=True), first, ValidateResult(outcome=outcome), GuideSignals()
        )
    assert error.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


def test_attempt_limit_and_candidate_lineage(scenario, provider):
    engine = RepairEngine(EngineSettings(max_attempts=1), provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    failed = ValidateResult(outcome=ValidateOutcome.STILL_CRASHES)
    with pytest.raises(RepairError) as capped:
        engine.refine(scenario, AnalyzeResult(ok=True), first, failed, GuideSignals())
    assert capped.value.category == Failure.ATTEMPT_LIMIT
    other = RepairEngine(EngineSettings(), provider, approved)
    with pytest.raises(RepairError) as mismatch:
        other.refine(
            scenario.model_copy(update={"run_id": "other-case-slot"}),
            AnalyzeResult(ok=True),
            first,
            failed,
            GuideSignals(),
        )
    assert mismatch.value.category == Failure.INVALID_REFINEMENT
    tampered = first.model_copy(update={"patched_function": _SOURCE})
    with pytest.raises(RepairError) as edited:
        engine.refine(scenario, AnalyzeResult(ok=True), tampered, failed, GuideSignals())
    assert edited.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


def test_refinement_rejects_changed_approved_context(scenario, provider):
    settings = EngineSettings()
    engine = RepairEngine(settings, provider, approved)
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    modified = RepairEngine(
        settings,
        provider,
        lambda *_: RepairInput(
            source=_SOURCE,
            expected_behavior="Use the sample inputs without rounding.",
            source_file="src/total.c",
            first_line=8,
        ),
    )
    with pytest.raises(RepairError) as error:
        modified.refine(
            scenario,
            AnalyzeResult(ok=True),
            first,
            ValidateResult(outcome=ValidateOutcome.STILL_CRASHES),
            GuideSignals(),
        )
    assert error.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


@pytest.mark.parametrize(
    "location, ranking", [(True, True), (False, True), (True, False), (False, False)]
)
def test_feature_config_is_supported_or_rejected_before_dispatch(
    scenario, provider, location, ranking
):
    analysis = AnalyzeResult(ok=True)
    baseline = RepairEngine(EngineSettings(), provider, approved).generate(scenario, analysis)
    validation = ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL)
    provider.calls.clear()
    engine = RepairEngine(
        EngineSettings(
            features=Features(location_prediction=location, trace_ranking=ranking),
        ),
        provider,
        approved,
    )
    if location:
        with pytest.raises(RepairError) as unsupported:
            engine.generate(scenario, analysis)
        assert unsupported.value.category == Failure.FEATURE_UNAVAILABLE
        with pytest.raises(RepairError) as unsupported:
            engine.refine(scenario, analysis, baseline, validation, GuideSignals(sink="sum"))
        assert unsupported.value.category == Failure.FEATURE_UNAVAILABLE
        assert not provider.calls
    elif ranking:
        # Trace ranking is applied at refine; generate is allowed.
        candidate = engine.generate(scenario, analysis)
        assert candidate.metadata["requested_features"]["trace_ranking"] is True
        assert candidate.metadata["effective_features"]["trace_ranking"] is False
        with pytest.raises(RepairError) as missing_baseline:
            engine.refine(scenario, analysis, baseline, validation, GuideSignals(tsc=0.5))
        assert missing_baseline.value.category == Failure.CONTEXT_UNAVAILABLE
        assert len(provider.calls) == 1
    else:
        candidate = engine.generate(scenario, analysis)
        assert candidate.metadata["requested_features"] == {
            "location_prediction": False,
            "trace_ranking": False,
        }
        assert candidate.metadata["effective_features"] == {
            "location_prediction": False,
            "trace_ranking": None,
        }


def test_refine_with_trace_ranking_keeps_scored_candidate(scenario, provider):
    analysis = AnalyzeResult(
        ok=True,
        metadata={
            "guide_baseline": GuideSignals(
                cwe="CWE-119",
                sink="memcpy",
                tsc=0.2,
                metadata={
                    "evidence": {
                        "sink": {
                            "file": "a.c",
                            "line": 1,
                            "function": "f",
                            "text": "memcpy",
                        }
                    }
                },
            )
        },
    )
    engine = RepairEngine(
        EngineSettings(features=Features(trace_ranking=True)),
        provider,
        approved,
    )
    first = engine.generate(scenario, analysis)
    guide = GuideSignals(
        cwe="CWE-119",
        sink="memcpy",
        tsc=0.8,
        metadata={
            "evidence": {
                "sink": {"file": "a.c", "line": 1, "function": "f", "text": "memcpy"}
            }
        },
    )
    refined = engine.refine(
        scenario,
        analysis,
        first,
        ValidateResult(outcome=ValidateOutcome.STILL_CRASHES),
        guide,
    )
    assert refined.metadata["phase"] == "refine"
    assert refined.metadata["effective_features"]["trace_ranking"] is True


def test_missing_context_has_no_provider_side_effect(scenario, provider):
    engine = RepairEngine(EngineSettings(), provider, approved)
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

    engine = RepairEngine(EngineSettings(), provider, unavailable)
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True))
    assert error.value.category == Failure.CONTEXT_UNAVAILABLE
    assert "private resolver detail" not in str(error.value)
    assert not provider.calls


@pytest.mark.parametrize(
    "response",
    [
        "not a completion object",
        '{"patched_function":""}',
        '{"patched_function":"  "}',
        '{"patched_function":"```code```"}',
        json.dumps({"patched_function": " \n  ```c\nint sum() { return 1; }\n  ```\t\n"}),
        json.dumps({"patched_function": "  int sum() {\x00 return 1; }\n"}),
        '{"patched_function":"int example() {}", "unexpected":"raw marker"}',
    ],
)
def test_malformed_candidate_is_redacted(scenario, response):
    engine = RepairEngine(EngineSettings(), MockProvider(response), approved)
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True))
    assert error.value.category == Failure.INVALID_CANDIDATE
    assert error.value.usage is not None and error.value.usage.requests == 0
    assert response not in str(error.value)


@pytest.mark.parametrize(
    "filename, patch",
    [
        ("sum.c", "    int sum(int a, int b) {\n        return a +  b;\n    }\n"),
        ("sum.cpp", "\tint total(int a, int b) const {\n\n\t\treturn a + b;\n\t}\n"),
    ],
)
def test_candidate_preserves_multiline_function_whitespace(scenario, filename, patch):
    engine = RepairEngine(
        EngineSettings(),
        MockProvider(json.dumps({"patched_function": patch})),
        lambda *_: RepairInput(
            source=patch.replace("a +", "a -"),
            expected_behavior="Add the operands.",
            first_line=8,
            source_file=filename,
        ),
    )
    analysis = AnalyzeResult(ok=True)
    candidate = engine.generate(scenario, analysis)
    restored = Candidate.model_validate_json(candidate.model_dump_json())
    assert restored.patched_function == patch
    assert (
        engine.refine(
            scenario,
            analysis,
            restored,
            ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL),
            GuideSignals(),
        ).patched_function
        == patch
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_attempts": 0},
        {"features": {"location_prediction": "true"}},
        {"unknown": "value"},
    ],
)
def test_invalid_engine_config(kwargs):
    with pytest.raises(ValidationError):
        EngineSettings.model_validate(kwargs)


@pytest.mark.parametrize("path", ["/absolute.c", "src/../parent.c"])
def test_approved_source_file_stays_relative(path):
    with pytest.raises(ValidationError):
        RepairInput(source=_SOURCE, expected_behavior="Add the operands.", source_file=path)


@pytest.mark.parametrize("coords", [{}, {"first_line": 8}, {"source_file": "src/sum.c"}])
def test_provider_requires_complete_source_location(scenario, provider, coords):
    engine = RepairEngine(
        EngineSettings(),
        provider,
        lambda *_: RepairInput(
            source=_SOURCE,
            expected_behavior="Add the terms.",
            **coords,
        ),
    )
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True))
    assert error.value.category == Failure.CONTEXT_UNAVAILABLE
    assert not provider.calls


def test_deterministic_mock_allows_no_source_location(scenario):
    engine = RepairEngine(
        EngineSettings(),
        MockProvider(json.dumps({"patched_function": _PATCH})),
        lambda *_: RepairInput(source=_SOURCE, expected_behavior="Add the terms."),
    )
    candidate = engine.generate(scenario, AnalyzeResult(ok=True))
    assert candidate.start_line is None and candidate.end_line is None
    assert "file" not in candidate.metadata


def test_operation_ids_use_scoped_scenario_and_checkpointed_attempt(scenario, provider):
    engine = RepairEngine(
        EngineSettings(), provider, lambda *_: approved("example", "arithmetic-regression")
    )
    first = engine.generate(scenario, AnalyzeResult(ok=True))
    restored = Scenario.model_validate_json(scenario.model_dump_json())
    assert first == engine.generate(restored, AnalyzeResult(ok=True))
    other_case = engine.generate(
        scenario.model_copy(update={"vul_id": "other"}),
        AnalyzeResult(ok=True),
    )
    assert first.metadata["operation_id"] != other_case.metadata["operation_id"]
    other_attempt = engine.generate(scenario, AnalyzeResult(ok=True), attempt=2)
    assert other_attempt.metadata["operation_id"] != first.metadata["operation_id"]
    assert other_attempt.attempt == 2
    with pytest.raises(RepairError) as error:
        engine.generate(scenario, AnalyzeResult(ok=True), attempt=4)
    assert error.value.category == Failure.ATTEMPT_LIMIT


def test_refine_rejects_inconsistent_candidate_range(scenario, provider):
    engine = RepairEngine(EngineSettings(), provider, approved)
    candidate = engine.generate(scenario, AnalyzeResult(ok=True))
    edited = candidate.model_copy(update={"end_line": candidate.end_line + 1})
    with pytest.raises(RepairError) as error:
        engine.refine(
            scenario,
            AnalyzeResult(ok=True),
            edited,
            ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL),
            GuideSignals(),
        )
    assert error.value.category == Failure.INVALID_REFINEMENT
    assert len(provider.calls) == 1


def test_candidate_range_uses_physical_lines(scenario, provider):
    engine = RepairEngine(
        EngineSettings(),
        provider,
        lambda *_: RepairInput(
            source="int total(int a, int b) {\f return a - b; }\r\n",
            expected_behavior="Add the terms.",
            first_line=8,
            source_file="src/total.c",
        ),
    )
    candidate = engine.generate(scenario, AnalyzeResult(ok=True))
    assert (candidate.start_line, candidate.end_line) == (8, 8)


def test_refinement_can_follow_selected_earlier_candidate(scenario, provider):
    engine: RepairAdapter = RepairEngine(EngineSettings(), provider, approved)
    ready = AnalyzeResult(ok=True)
    initial = engine.generate(scenario, ready, attempt=1)
    other = engine.generate(scenario, ready, attempt=2)
    refined = engine.refine(
        scenario,
        ready,
        initial,
        ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL),
        GuideSignals(sink="sum"),
        attempt=3,
    )
    assert refined.attempt == 3
    assert len({candidate.metadata["operation_id"] for candidate in (initial, other, refined)}) == 3


@pytest.mark.parametrize(("method", "default"), [("generate", 1), ("refine", None)])
def test_repair_adapter_exposes_the_concrete_attempt_contract(method, default):
    public = signature(getattr(RepairAdapter, method)).parameters["attempt"]
    concrete = signature(getattr(RepairEngine, method)).parameters["attempt"]
    assert public.kind == Parameter.KEYWORD_ONLY
    assert public.default == default
    assert public == concrete


def test_repair_adapter_exposes_the_concrete_guide_contract():
    public = signature(RepairAdapter.refine).parameters["guide"]
    concrete = signature(RepairEngine.refine).parameters["guide"]
    assert public.kind == Parameter.POSITIONAL_OR_KEYWORD
    assert public.default is Parameter.empty
    assert public.annotation == "GuideSignals"
    assert public == concrete


def test_orchestrator_refines_checkpoint_with_required_guide(tmp_path, scenario, provider):
    lab = create_autospec(LabAdapter, instance=True)
    lab.analyze.return_value = AnalyzeResult(ok=True)
    lab.validate.side_effect = [
        ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL),
        ValidateResult(outcome=ValidateOutcome.ACCEPT),
    ]
    lab.analyze_for_guide.side_effect = [RuntimeError("fixture guide unavailable"), GuideSignals()]
    engine = RepairEngine(EngineSettings(max_attempts=2), provider, approved)
    settings = Settings(runs_dir=tmp_path / "runs", max_attempts=2)
    store = ArtifactStore(settings.runs_dir)
    orchestrator = Orchestrator(lab, engine, store, settings)

    first = orchestrator.run(scenario, source_hash="fixture", resume=False)
    assert first.final_outcome == ValidateOutcome.ERROR and first.llm_calls == 1
    assert len(provider.calls) == 1

    resumed = orchestrator.run(scenario, source_hash="fixture", resume=True)
    assert resumed.resumed and resumed.final_outcome == ValidateOutcome.ACCEPT
    assert (resumed.attempts, resumed.llm_calls) == (2, 2)
    assert len(provider.calls) == 2
    refined = store.load_candidate(scenario.project, scenario.vul_id, scenario.run_id, 2)
    assert refined.metadata["phase"] == "refine"
    assert refined.metadata["operation_id"] == provider.calls[-1].operation_id
    assert refined.metadata["effective_features"]["trace_ranking"] is None
