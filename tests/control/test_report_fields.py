"""Required RunReport fields for handoff and resume semantics (design PR5-c1)."""

from __future__ import annotations

from pathlib import Path

from fakes import FakeLab, FakeRepair

from looprepair.contracts.models import ValidateOutcome
from looprepair.control.artifacts import ArtifactStore, analysis_cache_key
from looprepair.control.config import Settings
from looprepair.control.orchestrator import Orchestrator
from looprepair.contracts.models import AnalyzeResult, Scenario


def _scenario(tmp_path: Path) -> Scenario:
    return Scenario(
        project="libtiff",
        vul_id="CVE-2016-3186",
        run_id="run-1",
        bug_json=tmp_path / "bug.json",
        work_dir=tmp_path / "work",
    )


def test_report_carries_identity_ops_and_resume_flags(tmp_path: Path) -> None:
    settings = Settings(
        runs_dir=tmp_path / "runs",
        model_name="fake-model",
        experiment_id="exp-handoff",
    )
    store = ArtifactStore(settings.runs_dir)
    scenario = _scenario(tmp_path)
    first = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=False
    )
    assert first.run_id == "run-1"
    assert first.model_name == "fake-model"
    assert first.experiment_id == "exp-handoff"
    assert first.config_fingerprint == settings.config_fingerprint()
    assert first.final_outcome == ValidateOutcome.ACCEPT
    assert first.plausible is True
    assert isinstance(first.timings, list) and first.timings
    assert first.errors == []
    assert first.resumed is False
    assert first.analysis_cache_hit is False
    assert "llm_calls" in first.model_fields_set

    store.save_analyze(
        scenario.project,
        scenario.vul_id,
        scenario.run_id,
        AnalyzeResult(ok=True),
    )
    store.save_cache_key(
        scenario.project,
        scenario.vul_id,
        scenario.run_id,
        analysis_cache_key(
            scenario.project,
            scenario.vul_id,
            "src1",
            settings.config_fingerprint(),
        ),
    )
    second = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings).run(
        scenario, source_hash="src1", resume=True
    )
    assert second.resumed is True
    assert second.analysis_cache_hit is True
    assert second.config_fingerprint == first.config_fingerprint
