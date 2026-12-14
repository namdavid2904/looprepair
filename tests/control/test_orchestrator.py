"""Orchestrator behavior: skip, guide, attempt resume, report identity."""

from __future__ import annotations

from pathlib import Path

from fakes import FakeLab, FakeRepair

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    Scenario,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.control.artifacts import ArtifactStore, analysis_cache_key
from looprepair.control.config import Settings
from looprepair.control.orchestrator import Orchestrator


def _scenario(tmp_path: Path, run_id: str = "run-1") -> Scenario:
    return Scenario(
        project="libtiff",
        vul_id="CVE-2016-3186",
        run_id=run_id,
        bug_json=tmp_path / "bug.json",
        work_dir=tmp_path / "work",
    )


def _orch(
    tmp_path: Path,
    lab: FakeLab,
    repair: FakeRepair | None = None,
    **settings_kw: object,
) -> tuple[Orchestrator, FakeRepair, Settings]:
    repair = repair or FakeRepair()
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", **settings_kw)  # type: ignore[arg-type]
    store = ArtifactStore(settings.runs_dir)
    return Orchestrator(lab, repair, store, settings), repair, settings


def test_accept_on_first_attempt(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, repair, _ = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.plausible is True
    assert report.final_outcome == ValidateOutcome.ACCEPT
    assert report.attempts == 1
    assert report.llm_calls == 1
    assert repair.generate_calls == 1
    assert repair.refine_calls == 0
    assert lab.guide_calls == 0


def test_timeout_stops_without_refine(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.TIMEOUT])
    orch, repair, _ = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.final_outcome == ValidateOutcome.TIMEOUT
    assert report.llm_calls == 1
    assert repair.refine_calls == 0
    assert lab.guide_calls == 0


def test_max_attempts_stops_refine(tmp_path: Path) -> None:
    lab = FakeLab(
        [
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.COMPILE_FAIL,
            ValidateOutcome.STILL_CRASHES,
        ]
    )
    orch, repair, _ = _orch(tmp_path, lab, max_attempts=3)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.attempts == 3
    assert report.llm_calls == 3  # 1 generate + 2 refine
    assert repair.generate_calls == 1
    assert repair.refine_calls == 2
    assert lab.guide_calls == 2
    assert report.plausible is False


def test_resume_skips_analyze_on_key_match(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab)
    scenario = _scenario(tmp_path)
    orch.run(scenario, source_hash="src1")
    assert lab.analyze_calls == 1

    lab2 = FakeLab([ValidateOutcome.ACCEPT])
    repair2 = FakeRepair()
    orch2 = Orchestrator(lab2, repair2, ArtifactStore(settings.runs_dir), settings)
    report = orch2.run(scenario, source_hash="src1", resume=True)
    assert lab2.analyze_calls == 0
    assert report.analysis_cache_hit is True
    assert report.resumed is True


def test_resume_reanalyzes_on_key_mismatch(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab)
    scenario = _scenario(tmp_path)
    orch.run(scenario, source_hash="src1")

    lab2 = FakeLab([ValidateOutcome.ACCEPT])
    orch2 = Orchestrator(lab2, FakeRepair(), ArtifactStore(settings.runs_dir), settings)
    report = orch2.run(scenario, source_hash="src-OTHER", resume=True)
    assert lab2.analyze_calls == 1
    assert report.analysis_cache_hit is False


def test_refine_path_calls_guide_once(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    orch, repair, _ = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.plausible is True
    assert lab.guide_calls == 1
    assert repair.refine_calls == 1
    assert repair.last_guide is not None
    assert repair.last_guide.cwe == "CWE-119"


def test_guide_failure_is_error_without_refine(tmp_path: Path) -> None:
    lab = FakeLab(
        [ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT],
        guide_error=RuntimeError("guide down"),
    )
    orch, repair, _ = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.final_outcome == ValidateOutcome.ERROR
    assert repair.refine_calls == 0
    assert any("guide" in e for e in report.errors)
    assert report.attempts == 1


def test_attempt_resume_continues_without_regenerating(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    # Simulate interrupt after attempt 1 (still_crashes) — only one completed pair on disk.
    store.save_analyze("libtiff", "CVE-2016-3186", "run-1", AnalyzeResult(ok=True))
    key = analysis_cache_key(
        "libtiff", "CVE-2016-3186", "src1", settings.config_fingerprint()
    )
    store.save_cache_key("libtiff", "CVE-2016-3186", "run-1", key)
    store.save_candidate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        Candidate(patched_function="patch-1", attempt=1),
    )
    store.save_validate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        1,
        ValidateResult(outcome=ValidateOutcome.STILL_CRASHES),
    )
    assert store.completed_attempts("libtiff", "CVE-2016-3186", "run-1") == [1]

    lab2 = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    repair2 = FakeRepair()
    report = Orchestrator(lab2, repair2, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair2.generate_calls == 0
    assert repair2.refine_calls == 1
    assert lab2.guide_calls == 1
    assert report.plausible is True
    assert report.llm_calls == 1  # only this run's refine
    assert report.resumed is True
    assert report.analysis_cache_hit is True


def test_report_identity_fields_set(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab, experiment_id="exp-a")
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.run_id == "run-1"
    assert report.model_name == "fake-model"
    assert report.config_fingerprint == settings.config_fingerprint()
    assert report.experiment_id == "exp-a"
    assert report.timings
    assert isinstance(report.errors, list)
    loaded = ArtifactStore(settings.runs_dir).load_report(
        "libtiff", "CVE-2016-3186", "run-1"
    )
    assert loaded.config_fingerprint == report.config_fingerprint


def test_resume_without_source_hash_reanalyzes(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab)
    scenario = _scenario(tmp_path)
    orch.run(scenario, source_hash="src1")
    lab2 = FakeLab([ValidateOutcome.ACCEPT])
    report = Orchestrator(lab2, FakeRepair(), ArtifactStore(settings.runs_dir), settings).run(
        scenario, source_hash=None, resume=True
    )
    assert lab2.analyze_calls == 1
    assert report.analysis_cache_hit is False
