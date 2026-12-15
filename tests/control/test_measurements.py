"""Measurement provenance, LLM attempt ledger, and resume reconcile."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from looprepair.contracts.models import RunReport
from looprepair.control.artifacts import ArtifactStore
from looprepair.control.errors import ArtifactError
from looprepair.control.measurements import reconcile_llm_calls


def test_artifact_json_omits_unmeasured_defaults() -> None:
    report = RunReport(project="p", vul_id="v", run_id="run-1", attempts=0)
    payload = json.loads(report.artifact_json())
    assert "llm_calls" not in payload
    assert "wall_clock_seconds" not in payload
    assert payload["measured_fields"] == []


def test_artifact_json_attests_explicit_measurements() -> None:
    report = RunReport(
        project="p",
        vul_id="v",
        run_id="run-1",
        attempts=1,
        llm_calls=0,
        wall_clock_seconds=1.5,
    )
    payload = json.loads(report.artifact_json())
    assert payload["llm_calls"] == 0
    assert payload["wall_clock_seconds"] == 1.5
    assert set(payload["measured_fields"]) == {"llm_calls", "wall_clock_seconds"}


def test_load_legacy_zero_report_leaves_measurements_unset(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    root = store.run_dir("p", "v", "run-1")
    root.mkdir(parents=True)
    (root / "report.json").write_text(
        json.dumps(
            {
                "schema_version": "2",
                "project": "p",
                "vul_id": "v",
                "run_id": "run-1",
                "attempts": 1,
                "plausible": False,
                "resumed": False,
                "llm_calls": 0,
                "wall_clock_seconds": 0.0,
                "timings": [],
                "errors": [],
            }
        ),
        encoding="utf-8",
    )
    loaded = store.load_report("p", "v", "run-1")
    assert "llm_calls" not in loaded.model_fields_set
    assert "wall_clock_seconds" not in loaded.model_fields_set


def test_save_report_preserves_measured_zero(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    report = RunReport(
        project="p",
        vul_id="v",
        run_id="run-1",
        attempts=1,
        llm_calls=0,
        wall_clock_seconds=0.0,
    )
    store.save_report("p", "v", "run-1", report)
    raw = json.loads((store.run_dir("p", "v", "run-1") / "report.json").read_text())
    assert raw["llm_calls"] == 0
    assert set(raw["measured_fields"]) == {"llm_calls", "wall_clock_seconds"}
    loaded = store.load_report("p", "v", "run-1")
    assert "llm_calls" in loaded.model_fields_set
    assert loaded.llm_calls == 0


@pytest.mark.parametrize(
    ("attested", "ledger_count", "expected"),
    [
        (None, 0, None),
        (2, 0, 2),  # legacy report-only runs
        (None, 3, 3),
        (3, 3, 3),
        (1, 3, 3),  # report lagged; lift from ledger
    ],
)
def test_reconcile_llm_calls_happy_paths(
    attested: int | None, ledger_count: int, expected: int | None
) -> None:
    assert reconcile_llm_calls(attested=attested, ledger_count=ledger_count) == expected


def test_reconcile_llm_calls_fails_when_report_ahead_of_ledger() -> None:
    with pytest.raises(ArtifactError, match="llm_calls"):
        reconcile_llm_calls(attested=3, ledger_count=1)


def test_llm_attempt_ledger_counts_and_is_idempotent(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    assert store.count_llm_attempts("p", "v", "run-1") == 0
    assert store.begin_llm_attempt("p", "v", "run-1", attempt=1, phase="generate") is True
    assert store.begin_llm_attempt("p", "v", "run-1", attempt=1, phase="generate") is False
    assert store.count_llm_attempts("p", "v", "run-1") == 1
    store.finish_llm_attempt("p", "v", "run-1", attempt=1, status="failed")
    store.begin_llm_attempt("p", "v", "run-1", attempt=2, phase="refine")
    store.finish_llm_attempt("p", "v", "run-1", attempt=2, status="completed")
    assert store.count_llm_attempts("p", "v", "run-1") == 2
    records = store.list_llm_attempts("p", "v", "run-1")
    assert [r.attempt for r in records] == [1, 2]
    assert records[0].status == "failed"
    assert records[1].phase == "refine"


def test_corrupt_llm_attempt_ledger_fails_loud(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    root = store.run_dir("p", "v", "run-1")
    root.mkdir(parents=True)
    (root / "llm_attempt_1.json").write_text("{not-json", encoding="utf-8")
    with pytest.raises(ArtifactError, match="corrupt"):
        store.count_llm_attempts("p", "v", "run-1")


def test_backfill_llm_attempts_materializes_legacy_count(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    store.backfill_llm_attempts("p", "v", "run-1", 2)
    assert store.count_llm_attempts("p", "v", "run-1") == 2
    # Idempotent when rows already exist.
    store.backfill_llm_attempts("p", "v", "run-1", 2)
    assert store.count_llm_attempts("p", "v", "run-1") == 2
    records = store.list_llm_attempts("p", "v", "run-1")
    assert records[0].phase == "generate"
    assert records[1].phase == "refine"
    assert all(r.status == "completed" for r in records)
