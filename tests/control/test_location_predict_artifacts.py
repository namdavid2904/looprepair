"""location_predict_attempt checkpoints and clear-on-no-resume."""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import FakeLab, FakeRepair

from looprepair.contracts.models import Scenario, ValidateOutcome
from looprepair.control.artifacts import ArtifactStore, LocationPredictRecord
from looprepair.control.config import Settings
from looprepair.control.errors import ArtifactError
from looprepair.control.orchestrator import Orchestrator


def _record(attempt: int = 1) -> LocationPredictRecord:
    return LocationPredictRecord(
        attempt=attempt,
        sequence="1,2,[ADD],3",
        context_id="abc",
        requested_features={"location_prediction": True, "trace_ranking": False},
        vulnerable_hunks=[{"relative_line": 2, "file_line": 10, "line_text": "x();"}],
        usage={"origin": "mock"},
    )


def test_location_predict_round_trip(tmp_path: Path):
    store = ArtifactStore(tmp_path)
    record = _record()
    path = store.save_location_predict("libtiff", "CVE-1", "run-1", record)
    assert path.name == "location_predict_attempt_1.json"
    assert store.has_location_predict("libtiff", "CVE-1", "run-1", 1)
    assert store.load_location_predict("libtiff", "CVE-1", "run-1", 1) == record


def test_location_predict_missing_raises(tmp_path: Path):
    store = ArtifactStore(tmp_path)
    with pytest.raises(ArtifactError, match="missing checkpoint"):
        store.load_location_predict("libtiff", "CVE-1", "run-1", 1)


def test_clear_location_predicts_removes_all(tmp_path: Path):
    store = ArtifactStore(tmp_path)
    store.save_location_predict("libtiff", "CVE-1", "run-1", _record(1))
    store.save_location_predict("libtiff", "CVE-1", "run-1", _record(2))
    store.clear_location_predicts("libtiff", "CVE-1", "run-1")
    assert not store.has_location_predict("libtiff", "CVE-1", "run-1", 1)
    assert not store.has_location_predict("libtiff", "CVE-1", "run-1", 2)


def test_no_resume_clears_location_predicts(tmp_path: Path):
    settings = Settings(runs_dir=tmp_path / "runs", resume_by_default=False, max_attempts=1)
    store = ArtifactStore(settings.runs_dir)
    store.save_location_predict("libtiff", "CVE-2016-3186", "run-1", _record())
    scenario = Scenario(
        project="libtiff",
        vul_id="CVE-2016-3186",
        run_id="run-1",
        bug_json=tmp_path / "bug.json",
        work_dir=tmp_path / "work",
    )
    (tmp_path / "bug.json").write_text("{}")
    orch = Orchestrator(FakeLab([ValidateOutcome.ACCEPT]), FakeRepair(), store, settings)
    orch.run(scenario, resume=False)
    assert not store.has_location_predict("libtiff", "CVE-2016-3186", "run-1", 1)
