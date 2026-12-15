"""Orchestrator behavior: skip, guide, attempt resume, report identity, crashes."""

from __future__ import annotations

from pathlib import Path

from fakes import FakeLab, FakeRepair

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    RunReport,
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


def _seed_analyze(store: ArtifactStore, settings: Settings, source_hash: str = "src1") -> None:
    store.save_analyze("libtiff", "CVE-2016-3186", "run-1", AnalyzeResult(ok=True))
    key = analysis_cache_key("libtiff", "CVE-2016-3186", source_hash, settings.config_fingerprint())
    store.save_cache_key("libtiff", "CVE-2016-3186", "run-1", key)


def _seed_attempt(
    store: ArtifactStore,
    attempt: int,
    outcome: ValidateOutcome,
    *,
    patched: str | None = None,
) -> None:
    store.save_candidate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        Candidate(patched_function=patched or f"patch-{attempt}", attempt=attempt),
    )
    store.save_validate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        attempt,
        ValidateResult(outcome=outcome),
    )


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
    assert report.llm_calls == 1  # cumulative from prior report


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
    assert report.plausible is False
    assert repair.refine_calls == 0
    assert any("guide" in e for e in report.errors)
    assert report.attempts == 1


def test_attempt_resume_continues_without_regenerating(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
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
    assert report.llm_calls == 1
    assert report.resumed is True
    assert report.analysis_cache_hit is True


def test_resume_runs_final_attempt_after_two_still_crashes(tmp_path: Path) -> None:
    """Issue 1: after attempts 1–2 still_crashes on disk, resume must run attempt 3."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    _seed_attempt(store, 2, ValidateOutcome.STILL_CRASHES)

    lab = FakeLab(
        [
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.ACCEPT,
        ]
    )
    repair = FakeRepair()
    report = Orchestrator(lab, repair, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair.generate_calls == 0
    assert repair.refine_calls == 1
    assert lab.validate_calls == 1
    assert report.attempts == 3
    assert report.plausible is True
    assert report.final_outcome == ValidateOutcome.ACCEPT


def test_resume_revalidates_orphan_candidate_attempt_2(tmp_path: Path) -> None:
    """Issue 2: candidate_2 without validate_2 must re-validate, not refine again."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    store.save_candidate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        Candidate(patched_function="orphan-patch-2", attempt=2),
    )

    lab = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    repair = FakeRepair()
    report = Orchestrator(lab, repair, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair.generate_calls == 0
    assert repair.refine_calls == 0
    assert lab.validate_calls == 1
    assert (
        store.load_candidate("libtiff", "CVE-2016-3186", "run-1", 2).patched_function
        == "orphan-patch-2"
    )
    assert report.plausible is True
    assert report.final_outcome == ValidateOutcome.ACCEPT
    assert report.llm_calls == 0


def test_resume_revalidates_orphan_candidate_attempt_1(tmp_path: Path) -> None:
    """Orphan at attempt 1 (no completed pairs) still re-validates only."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    store.save_candidate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        Candidate(patched_function="orphan-1", attempt=1),
    )
    lab = FakeLab([ValidateOutcome.ACCEPT])
    repair = FakeRepair()
    report = Orchestrator(lab, repair, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair.generate_calls == 0
    assert repair.refine_calls == 0
    assert lab.validate_calls == 1
    assert report.plausible is True


def test_orphan_still_crashes_then_continues_refine(tmp_path: Path) -> None:
    """Orphan re-validate that still fails must continue the refine loop."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    store.save_candidate(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        Candidate(patched_function="orphan-2", attempt=2),
    )
    lab = FakeLab(
        [
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.STILL_CRASHES,  # re-validate orphan 2
            ValidateOutcome.ACCEPT,  # after refine → attempt 3
        ]
    )
    repair = FakeRepair()
    report = Orchestrator(lab, repair, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair.refine_calls == 1
    assert report.attempts == 3
    assert report.plausible is True


def test_exception_during_validate_sets_error_outcome(tmp_path: Path) -> None:
    """Issue 4: crash after a finished still_crashes must not look finished."""

    class BoomLab(FakeLab):
        def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
            self.validate_calls += 1
            if candidate.attempt >= 2:
                raise RuntimeError("validate boom")
            return super().validate(scenario, candidate)

    lab = BoomLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    orch, _, _ = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.final_outcome == ValidateOutcome.ERROR
    assert report.plausible is False
    assert any("validate boom" in e for e in report.errors)


def test_exception_during_rebuild_sets_error(tmp_path: Path) -> None:
    class BoomLab(FakeLab):
        def rebuild(self, scenario: Scenario) -> None:
            raise RuntimeError("docker dead")

    orch, _, _ = _orch(tmp_path, BoomLab())
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    assert report.final_outcome == ValidateOutcome.ERROR
    assert report.plausible is False
    assert report.attempts == 0
    assert any("docker dead" in e for e in report.errors)


def test_successful_resume_clears_seeded_errors_from_prior_failure(tmp_path: Path) -> None:
    """Prior LabError strings must not keep CLI/batch failing after ACCEPT."""
    scenario = _scenario(tmp_path)

    class BoomOnce(FakeLab):
        def rebuild(self, scenario: Scenario) -> None:
            raise RuntimeError("configure exit 77")

    failed_orch, _, settings = _orch(tmp_path, BoomOnce())
    first = failed_orch.run(scenario, source_hash="src1", resume=False)
    assert first.final_outcome == ValidateOutcome.ERROR
    assert any("configure exit 77" in e for e in first.errors)

    second = Orchestrator(
        FakeLab([ValidateOutcome.ACCEPT]),
        FakeRepair(),
        failed_orch.store,
        settings,
    ).run(scenario, source_hash="src1", resume=True)
    assert second.final_outcome == ValidateOutcome.ACCEPT
    assert second.plausible is True
    assert second.errors == []


def test_failed_refine_counts_llm_call(tmp_path: Path) -> None:
    """Issue 7: provider failure after invoke still increments llm_calls."""

    class BoomRepair(FakeRepair):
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
            self.refine_calls += 1
            raise RuntimeError("provider 500")

    lab = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    report = Orchestrator(lab, BoomRepair(), ArtifactStore(settings.runs_dir), settings).run(
        _scenario(tmp_path), source_hash="src1"
    )
    assert report.llm_calls == 2  # generate + failed refine
    assert report.final_outcome == ValidateOutcome.ERROR
    assert report.plausible is False


def test_failed_generate_counts_llm_call(tmp_path: Path) -> None:
    class BoomRepair(FakeRepair):
        def generate(
            self, scenario: Scenario, analyze: AnalyzeResult, *, attempt: int = 1
        ) -> Candidate:
            self.generate_calls += 1
            raise RuntimeError("provider 500")

    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    report = Orchestrator(FakeLab(), BoomRepair(), ArtifactStore(settings.runs_dir), settings).run(
        _scenario(tmp_path), source_hash="src1"
    )
    assert report.llm_calls == 1
    assert report.final_outcome == ValidateOutcome.ERROR


def test_resume_preserves_prior_llm_calls(tmp_path: Path) -> None:
    """Issue 3: cumulative llm_calls across resume for the same run_id."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    _seed_attempt(store, 2, ValidateOutcome.STILL_CRASHES)
    store.save_report(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        RunReport(
            project="libtiff",
            vul_id="CVE-2016-3186",
            run_id="run-1",
            attempts=2,
            llm_calls=2,
            plausible=False,
            resumed=False,
            final_outcome=ValidateOutcome.STILL_CRASHES,
            model_name="fake-model",
            config_fingerprint=settings.config_fingerprint(),
        ),
    )

    lab = FakeLab(
        [
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.STILL_CRASHES,
            ValidateOutcome.ACCEPT,
        ]
    )
    report = Orchestrator(lab, FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert report.llm_calls == 3  # 2 prior + 1 refine
    assert report.plausible is True


def test_terminal_resume_keeps_cumulative_llm_calls(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab)
    scenario = _scenario(tmp_path)
    first = orch.run(scenario, source_hash="src1")
    assert first.llm_calls == 1
    second = Orchestrator(
        FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), ArtifactStore(settings.runs_dir), settings
    ).run(scenario, source_hash="src1", resume=True)
    assert second.plausible is True
    assert second.llm_calls == 1
    assert second.resumed is True


def test_corrupt_prior_report_on_resume_is_error(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.ACCEPT)
    bad = store.run_dir("libtiff", "CVE-2016-3186", "run-1") / "report.json"
    bad.write_text("{not-json", encoding="utf-8")
    report = Orchestrator(FakeLab(), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert report.final_outcome == ValidateOutcome.ERROR
    assert report.plausible is False
    assert any("corrupt" in e.lower() or "ArtifactError" in e for e in report.errors)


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
    loaded = ArtifactStore(settings.runs_dir).load_report("libtiff", "CVE-2016-3186", "run-1")
    assert loaded.config_fingerprint == report.config_fingerprint


def test_resume_rejects_conflicting_report_fingerprint_without_touching_checkpoints(
    tmp_path: Path,
) -> None:
    scenario = _scenario(tmp_path)
    original, _, settings = _orch(tmp_path, FakeLab(), max_attempts=1)
    assert original.run(scenario, resume=False).final_outcome == ValidateOutcome.ACCEPT
    ids = (scenario.project, scenario.vul_id, scenario.run_id)
    run_dir = original.store.run_dir(*ids)
    before = {entry.name: entry.read_bytes() for entry in run_dir.iterdir()}

    lab = FakeLab()
    repair = FakeRepair()
    changed = settings.model_copy(update={"max_attempts": 2})
    report = Orchestrator(lab, repair, original.store, changed).run(scenario, resume=True)

    assert report.final_outcome == ValidateOutcome.ERROR
    assert "resume configuration differs" in report.errors[0]
    assert "llm_calls" not in report.model_fields_set
    assert lab.rebuild_calls == repair.generate_calls == repair.refine_calls == 0
    assert {entry.name: entry.read_bytes() for entry in run_dir.iterdir()} == before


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


def test_happy_path_writes_llm_ledger(tmp_path: Path) -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    orch, _, settings = _orch(tmp_path, lab)
    report = orch.run(_scenario(tmp_path), source_hash="src1")
    store = ArtifactStore(settings.runs_dir)
    assert report.llm_calls == 1
    assert store.count_llm_attempts("libtiff", "CVE-2016-3186", "run-1") == 1
    records = store.list_llm_attempts("libtiff", "CVE-2016-3186", "run-1")
    assert records[0].phase == "generate"
    assert records[0].status == "completed"
    loaded = store.load_report("libtiff", "CVE-2016-3186", "run-1")
    assert "llm_calls" in loaded.model_fields_set
    assert loaded.llm_calls == 1


def test_failed_generate_marks_ledger_failed(tmp_path: Path) -> None:
    class BoomRepair(FakeRepair):
        def generate(
            self, scenario: Scenario, analyze: AnalyzeResult, *, attempt: int = 1
        ) -> Candidate:
            self.generate_calls += 1
            raise RuntimeError("provider 500")

    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    report = Orchestrator(FakeLab(), BoomRepair(), store, settings).run(
        _scenario(tmp_path), source_hash="src1"
    )
    assert report.llm_calls == 1
    assert store.count_llm_attempts("libtiff", "CVE-2016-3186", "run-1") == 1
    assert store.list_llm_attempts("libtiff", "CVE-2016-3186", "run-1")[0].status == "failed"


def test_resume_lifts_llm_calls_from_ledger_when_report_lags(tmp_path: Path) -> None:
    """Crash after ledger/candidate but before save_report: lift from ledger."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, phase="generate")
    store.finish_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, status="completed")
    # Stale report under-counts (lagged behind ledger).
    store.save_report(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        RunReport(
            project="libtiff",
            vul_id="CVE-2016-3186",
            run_id="run-1",
            attempts=1,
            llm_calls=0,
            plausible=False,
            resumed=False,
            final_outcome=ValidateOutcome.STILL_CRASHES,
            model_name="fake-model",
            config_fingerprint=settings.config_fingerprint(),
        ),
    )

    lab = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    report = Orchestrator(lab, FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert report.llm_calls == 2  # lifted 1 from ledger + 1 refine
    assert store.count_llm_attempts("libtiff", "CVE-2016-3186", "run-1") == 2
    assert report.plausible is True


def test_resume_fails_when_report_ahead_of_ledger(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, phase="generate")
    store.finish_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, status="completed")
    store.save_report(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        RunReport(
            project="libtiff",
            vul_id="CVE-2016-3186",
            run_id="run-1",
            attempts=1,
            llm_calls=5,
            plausible=False,
            resumed=False,
            final_outcome=ValidateOutcome.STILL_CRASHES,
            model_name="fake-model",
            config_fingerprint=settings.config_fingerprint(),
        ),
    )
    report = Orchestrator(FakeLab(), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert report.final_outcome == ValidateOutcome.ERROR
    assert report.plausible is False
    assert any("llm_calls" in e for e in report.errors)


def test_seed_fail_loud_survives_second_resume(tmp_path: Path) -> None:
    """Seed ArtifactError must not overwrite report.json or the next resume continues."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, phase="generate")
    store.finish_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, status="completed")
    store.save_report(
        "libtiff",
        "CVE-2016-3186",
        "run-1",
        RunReport(
            project="libtiff",
            vul_id="CVE-2016-3186",
            run_id="run-1",
            attempts=1,
            llm_calls=5,
            plausible=False,
            resumed=False,
            final_outcome=ValidateOutcome.STILL_CRASHES,
            model_name="fake-model",
            config_fingerprint=settings.config_fingerprint(),
        ),
    )
    first = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert first.final_outcome == ValidateOutcome.ERROR
    disk = store.load_report("libtiff", "CVE-2016-3186", "run-1")
    assert disk.llm_calls == 5
    assert "llm_calls" in disk.model_fields_set
    second = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert second.final_outcome == ValidateOutcome.ERROR
    assert second.plausible is False
    assert any("llm_calls" in e for e in second.errors)


def test_corrupt_prior_report_not_overwritten_on_resume(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.ACCEPT)
    bad = store.run_dir("libtiff", "CVE-2016-3186", "run-1") / "report.json"
    bad.write_text("{not-json", encoding="utf-8")
    first = Orchestrator(FakeLab(), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert first.final_outcome == ValidateOutcome.ERROR
    assert bad.read_text(encoding="utf-8") == "{not-json"
    second = Orchestrator(FakeLab(), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert second.final_outcome == ValidateOutcome.ERROR
    assert bad.read_text(encoding="utf-8") == "{not-json"


def test_resume_does_not_double_count_existing_ledger_row(tmp_path: Path) -> None:
    """Ledger without candidate: retry generate once, keep llm_calls==1."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, phase="generate")
    # Crash before candidate: status stays started.

    lab = FakeLab([ValidateOutcome.ACCEPT])
    repair = FakeRepair()
    report = Orchestrator(lab, repair, store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert repair.generate_calls == 1
    assert report.llm_calls == 1
    assert store.count_llm_attempts("libtiff", "CVE-2016-3186", "run-1") == 1


def test_fresh_run_clears_prior_ledger(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model")
    store = ArtifactStore(settings.runs_dir)
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=1, phase="generate")
    store.begin_llm_attempt("libtiff", "CVE-2016-3186", "run-1", attempt=2, phase="refine")
    report = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings).run(
        _scenario(tmp_path), source_hash="src1", resume=False
    )
    assert report.llm_calls == 1
    assert store.count_llm_attempts("libtiff", "CVE-2016-3186", "run-1") == 1


def test_unmeasured_prior_report_does_not_seed_fake_zero(tmp_path: Path) -> None:
    """Legacy report.json with default zeros must not attest llm_calls=0 on resume."""
    settings = Settings(runs_dir=tmp_path / "runs", model_name="fake-model", max_attempts=3)
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    _seed_analyze(store, settings)
    _seed_attempt(store, 1, ValidateOutcome.STILL_CRASHES)
    root = store.run_dir("libtiff", "CVE-2016-3186", "run-1")
    (root / "report.json").write_text(
        '{"schema_version":"2","project":"libtiff","vul_id":"CVE-2016-3186",'
        '"run_id":"run-1","attempts":1,"plausible":false,"resumed":false,'
        '"llm_calls":0,"wall_clock_seconds":0.0,"timings":[],"errors":[],'
        '"final_outcome":"still_crashes"}',
        encoding="utf-8",
    )
    lab = FakeLab([ValidateOutcome.STILL_CRASHES, ValidateOutcome.ACCEPT])
    report = Orchestrator(lab, FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert report.llm_calls == 1  # only this process's refine; not "0 + 1" from fake zero
    assert report.plausible is True
