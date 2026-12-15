"""Artifact store tests: run_id isolation, atomic I/O, cache keys."""

from __future__ import annotations

from pathlib import Path

import pytest

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    RunReport,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.control.artifacts import (
    ArtifactStore,
    analysis_cache_key,
    compute_source_hash,
)
from looprepair.control.errors import ArtifactError


def test_save_and_load_analyze_round_trip(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    result = AnalyzeResult(ok=True, bug_type="overflow")
    store.save_analyze("libxml2", "CVE-1", "run-a", result)
    assert store.has_analyze("libxml2", "CVE-1", "run-a")
    assert store.load_analyze("libxml2", "CVE-1", "run-a") == result


def test_load_analyze_missing_raises(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    with pytest.raises(ArtifactError):
        store.load_analyze("p", "v", "run-a")


def test_load_analyze_corrupt_raises(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    path = store.run_dir("p", "v", "run-a")
    path.mkdir(parents=True)
    (path / "analyze.json").write_text("{not-json", encoding="utf-8")
    with pytest.raises(ArtifactError):
        store.load_analyze("p", "v", "run-a")


def test_empty_run_id_rejected(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    with pytest.raises(ArtifactError):
        store.run_dir("p", "v", "")


@pytest.mark.parametrize(
    ("project", "vul_id", "run_id"),
    [
        ("p", "v", "../../../evil"),
        ("p", "v", "../escape"),
        ("p", "v", "run/nested"),
        ("p", "v", "run\\nested"),
        ("../p", "v", "run-1"),
        ("p", "v/..", "run-1"),
        ("p", "v", "."),
        ("p", "v", ".."),
    ],
)
def test_path_traversal_ids_rejected(
    tmp_path: Path, project: str, vul_id: str, run_id: str
) -> None:
    store = ArtifactStore(tmp_path)
    with pytest.raises(ArtifactError):
        store.run_dir(project, vul_id, run_id)
    with pytest.raises(ArtifactError):
        store.save_analyze(project, vul_id, run_id, AnalyzeResult(ok=True))


def test_analysis_cache_key_stable() -> None:
    a = analysis_cache_key("a", "b", "deadbeef", "cfg1")
    b = analysis_cache_key("a", "b", "deadbeef", "cfg1")
    c = analysis_cache_key("a", "b", "deadbeef", "cfg2")
    assert a == b
    assert a != c


def test_compute_source_hash_changes_with_bytes(tmp_path: Path) -> None:
    f = tmp_path / "f.c"
    f.write_text("int x;", encoding="utf-8")
    h1 = compute_source_hash([f])
    f.write_text("int y;", encoding="utf-8")
    h2 = compute_source_hash([f])
    assert h1 != h2


def test_two_run_ids_do_not_share_analyze(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    a = AnalyzeResult(ok=True, bug_type="a")
    b = AnalyzeResult(ok=True, bug_type="b")
    store.save_analyze("p", "v", "run-1", a)
    store.save_analyze("p", "v", "run-2", b)
    assert store.load_analyze("p", "v", "run-1").bug_type == "a"
    assert store.load_analyze("p", "v", "run-2").bug_type == "b"
    assert store.run_dir("p", "v", "run-1") != store.run_dir("p", "v", "run-2")


def test_candidate_validate_report_round_trip(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    cand = Candidate(patched_function="void f(void){}", attempt=1)
    val = ValidateResult(outcome=ValidateOutcome.STILL_CRASHES, message="asan")
    report = RunReport(
        project="p",
        vul_id="v",
        run_id="run-1",
        attempts=1,
        model_name="gpt-4o-mini",
        config_fingerprint="cfg1",
    )
    store.save_candidate("p", "v", "run-1", cand)
    store.save_validate("p", "v", "run-1", 1, val)
    store.save_report("p", "v", "run-1", report)
    assert store.load_candidate("p", "v", "run-1", 1) == cand
    assert store.load_validate("p", "v", "run-1", 1) == val
    assert store.load_report("p", "v", "run-1").run_id == "run-1"


def test_cache_key_matches_helper(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    key = analysis_cache_key("p", "v", "hash1", "cfg1")
    store.save_cache_key("p", "v", "run-1", key)
    assert store.cache_key_matches("p", "v", "run-1", key) is True
    assert store.cache_key_matches("p", "v", "run-1", "other") is False
    assert store.cache_key_matches("p", "v", "missing-run", key) is False


def test_replacing_analysis_invalidates_its_previous_key(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    scope = ("p", "v", "run-1")
    other_scope = ("p", "v", "run-2")
    store.save_analyze(*scope, AnalyzeResult(ok=True, bug_type="old"))
    store.save_cache_key(*scope, "old-key")
    store.save_cache_key(*other_scope, "other-key")

    # The second write in the protocol (the new key) hasn't happened yet.
    store.save_analyze(*scope, AnalyzeResult(ok=True, bug_type="new"))
    assert store.load_analyze(*scope).bug_type == "new"
    assert not store.cache_key_matches(*scope, "old-key")
    assert store.cache_key_matches(*other_scope, "other-key")
    store.save_cache_key(*scope, "new-key")
    assert store.cache_key_matches(*scope, "new-key")


@pytest.mark.parametrize("field", ["project", "vul_id", "run_id"])
def test_report_scope_is_checked_on_save_and_load(tmp_path: Path, field: str) -> None:
    store = ArtifactStore(tmp_path)
    scope = ("p", "v", "run-1")
    report = RunReport(project="p", vul_id="v", run_id="run-1", attempts=0, llm_calls=0)
    path = store.save_report(*scope, report)
    original = path.read_bytes()
    foreign = report.model_copy(update={field: "different"})

    with pytest.raises(ArtifactError, match="report identity"):
        store.save_report(*scope, foreign)
    assert path.read_bytes() == original
    loaded = store.load_report(*scope)
    assert loaded.llm_calls == 0 and "llm_calls" in loaded.model_fields_set
    assert "wall_clock_seconds" not in loaded.model_fields_set

    path.write_text(foreign.artifact_json(), encoding="utf-8")
    with pytest.raises(ArtifactError, match="report identity"):
        store.load_report(*scope)


def test_completed_attempts_and_has_helpers(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    assert store.completed_attempts("p", "v", "run-1") == []
    store.save_candidate("p", "v", "run-1", Candidate(patched_function="a", attempt=1))
    assert store.has_candidate("p", "v", "run-1", 1) is True
    assert store.has_validate("p", "v", "run-1", 1) is False
    assert store.completed_attempts("p", "v", "run-1") == []
    store.save_validate(
        "p", "v", "run-1", 1, ValidateResult(outcome=ValidateOutcome.STILL_CRASHES)
    )
    store.save_candidate("p", "v", "run-1", Candidate(patched_function="b", attempt=2))
    store.save_validate("p", "v", "run-1", 2, ValidateResult(outcome=ValidateOutcome.ACCEPT))
    assert store.completed_attempts("p", "v", "run-1") == [1, 2]


def test_completed_attempts_raises_on_corrupt_validate(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    store.save_candidate("p", "v", "run-1", Candidate(patched_function="a", attempt=1))
    bad = store.run_dir("p", "v", "run-1") / "validate_attempt_1.json"
    bad.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ArtifactError, match="corrupt"):
        store.completed_attempts("p", "v", "run-1")
