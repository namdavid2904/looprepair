"""Contract round-trip and enum exhaustiveness tests (no Docker / LLM)."""

from __future__ import annotations

from pathlib import Path

import pytest

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    RunReport,
    Scenario,
    StageTiming,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.lab.base import LabAdapter
from looprepair.repair.base import RepairAdapter


def test_validate_outcome_exhaustiveness() -> None:
    assert {o.value for o in ValidateOutcome} == {
        "accept",
        "compile_fail",
        "still_crashes",
        "timeout",
        "error",
    }


def test_scenario_candidate_round_trip(tmp_path: Path) -> None:
    scenario = Scenario(
        project="libxml2",
        vul_id="CVE-2017-5969",
        run_id="run-1",
        bug_json=tmp_path / "bug.json",
        work_dir=tmp_path / "work",
    )
    payload = scenario.model_dump(mode="json")
    restored = Scenario.model_validate(payload)
    assert restored == scenario

    candidate = Candidate(
        patched_function="int foo(void) { return 0; }",
        start_line=10,
        end_line=20,
        attempt=1,
        metadata={"source": "generate"},
    )
    restored_c = Candidate.model_validate(candidate.model_dump(mode="json"))
    assert restored_c == candidate


def test_analyze_validate_report_round_trip(tmp_path: Path) -> None:
    analyze = AnalyzeResult(
        ok=True,
        localization_path=tmp_path / "loc.json",
        taint_path=tmp_path / "taint.json",
        bug_type="heap-buffer-overflow",
    )
    validate = ValidateResult(
        outcome=ValidateOutcome.COMPILE_FAIL,
        message="missing semicolon",
    )
    report = RunReport(
        project="libxml2",
        vul_id="CVE-2017-5969",
        run_id="run-1",
        attempts=2,
        plausible=False,
        resumed=True,
        llm_calls=2,
        wall_clock_seconds=12.5,
        timings=[
            StageTiming(stage="analyze", seconds=3.0),
            StageTiming(stage="validate", seconds=1.5),
        ],
        errors=["interrupted once"],
        final_outcome=ValidateOutcome.COMPILE_FAIL,
    )

    assert AnalyzeResult.model_validate(analyze.model_dump(mode="json")) == analyze
    assert ValidateResult.model_validate(validate.model_dump(mode="json")) == validate
    assert RunReport.model_validate(report.model_dump(mode="json")) == report


def test_lab_and_repair_protocols_are_structural() -> None:
    class FakeLab:
        def rebuild(self, scenario: Scenario) -> None:
            return None

        def analyze(self, scenario: Scenario) -> AnalyzeResult:
            return AnalyzeResult(ok=False, skip_reason="fixture")

        def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
            return ValidateResult(outcome=ValidateOutcome.ACCEPT)

        def analyze_for_guide(self, scenario: Scenario, candidate: Candidate) -> GuideSignals:
            return GuideSignals(cwe="CWE-119", sink="memcpy")

    class FakeRepair:
        def generate(
            self, scenario: Scenario, analyze: AnalyzeResult, *, attempt: int = 1
        ) -> Candidate:
            return Candidate(patched_function="x", attempt=attempt)

        def refine(
            self,
            scenario: Scenario,
            analyze: AnalyzeResult,
            prev_candidate: Candidate,
            prev_validate: ValidateResult,
            guide: GuideSignals,
            *,
            attempt: int | None = None,
        ) -> Candidate:
            next_attempt = prev_candidate.attempt + 1 if attempt is None else attempt
            return Candidate(patched_function="y", attempt=next_attempt)

    def uses_lab(lab: LabAdapter) -> None:
        assert lab is not None

    def uses_repair(repair: RepairAdapter) -> None:
        scenario = Scenario(
            project="fixture",
            vul_id="arithmetic",
            run_id="test-run",
            bug_json=Path("fixture.json"),
            work_dir=Path("fixture"),
        )
        analyze = AnalyzeResult(ok=True)
        validation = ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL)
        first = repair.generate(scenario, analyze)
        assert first.attempt == 1
        assert repair.generate(scenario, analyze, attempt=2).attempt == 2
        assert repair.refine(scenario, analyze, first, validation, GuideSignals()).attempt == 2
        guide = GuideSignals(sink="sum")
        assert repair.refine(scenario, analyze, first, validation, guide, attempt=3).attempt == 3

    uses_lab(FakeLab())
    uses_repair(FakeRepair())


@pytest.mark.parametrize("outcome", list(ValidateOutcome))
def test_validate_result_accepts_all_outcomes(outcome: ValidateOutcome) -> None:
    result = ValidateResult(outcome=outcome)
    assert ValidateResult.model_validate(result.model_dump(mode="json")).outcome == outcome


def test_run_report_default_schema_version() -> None:
    report = RunReport(project="p", vul_id="v", run_id="run-1", attempts=0)
    assert report.schema_version == "2"


def test_run_report_artifact_json_round_trip_preserves_measured_zero() -> None:
    report = RunReport(
        project="p",
        vul_id="v",
        run_id="run-1",
        attempts=1,
        llm_calls=0,
        wall_clock_seconds=0.0,
    )
    loaded = RunReport.model_validate_json(report.artifact_json())
    assert "llm_calls" in loaded.model_fields_set
    assert loaded.llm_calls == 0
    assert loaded.measured_fields is not None
    assert "llm_calls" in loaded.measured_fields


def test_guide_signals_round_trip() -> None:
    raw = GuideSignals(
        cwe="CWE-119",
        sink="memcpy",
        taint_summary="src→sink",
        tsc=0.8,
        unique_taint_statements=8,
        total_statements=10,
        taint_log_lines=12,
    ).model_dump_json()

    loaded = GuideSignals.model_validate_json(raw)

    assert loaded.cwe == "CWE-119"
    assert loaded.sink == "memcpy"
    assert loaded.taint_summary == "src→sink"
    assert loaded.tsc == 0.8
    assert loaded.unique_taint_statements == 8
    assert loaded.total_statements == 10
    assert loaded.taint_log_lines == 12


def test_run_report_identity_defaults() -> None:
    report = RunReport(project="p", vul_id="v", run_id="run-1", attempts=0)
    assert report.run_id == "run-1"
    assert report.experiment_id is None
    assert report.model_name is None
    assert report.config_fingerprint is None
    assert report.analysis_cache_hit is None


def test_scenario_and_report_reject_path_segments() -> None:
    with pytest.raises(ValueError):
        Scenario(
            project="p",
            vul_id="v",
            run_id="../escape",
            bug_json=Path("bug.json"),
            work_dir=Path("work"),
        )
    with pytest.raises(ValueError):
        RunReport(project="p", vul_id="v", run_id="", attempts=0)
    with pytest.raises(ValueError):
        RunReport(project="p/q", vul_id="v", run_id="run-1", attempts=0)


def test_lab_adapter_stub_returns_guide_signals(tmp_path: Path) -> None:
    class StubLab:
        def rebuild(self, scenario: Scenario) -> None:
            return None

        def analyze(self, scenario: Scenario) -> AnalyzeResult:
            return AnalyzeResult(ok=True)

        def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
            return ValidateResult(outcome=ValidateOutcome.ACCEPT)

        def analyze_for_guide(self, scenario: Scenario, candidate: Candidate) -> GuideSignals:
            return GuideSignals(cwe="CWE-119")

    scenario = Scenario(
        project="p",
        vul_id="v",
        run_id="run-1",
        bug_json=tmp_path / "bug.json",
        work_dir=tmp_path / "work",
    )
    candidate = Candidate(patched_function="x", attempt=1)
    lab: LabAdapter = StubLab()
    signals = lab.analyze_for_guide(scenario, candidate)
    assert signals.cwe == "CWE-119"


def test_guide_signals_rejects_incomplete_taint_ratio() -> None:
    with pytest.raises(ValueError, match="provided together"):
        GuideSignals(unique_taint_statements=8)


def test_guide_signals_rejects_unique_count_above_total() -> None:
    with pytest.raises(ValueError, match="cannot exceed"):
        GuideSignals(unique_taint_statements=120, total_statements=100)


def test_guide_signals_rejects_zero_total() -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        GuideSignals(unique_taint_statements=0, total_statements=0)


def test_guide_signals_rejects_conflicting_tsc_and_ratio() -> None:
    with pytest.raises(ValueError, match="tsc must match"):
        GuideSignals(
            tsc=0.7,
            unique_taint_statements=8,
            total_statements=10,
        )


def test_guide_signals_accepts_matching_tsc_and_ratio() -> None:
    signals = GuideSignals(
        tsc=0.8,
        unique_taint_statements=8,
        total_statements=10,
    )
    assert signals.tsc == 0.8
