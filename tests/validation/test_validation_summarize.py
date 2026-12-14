from looprepair.validation.artifacts import ValidationArtifacts
from looprepair.validation.summarize import (
    collect,
    load_baseline,
    mcnemar_exact,
    to_markdown,
    totals,
)


def save(store, vul_id, run_id, attempt, cid, outcome, crashes=True):
    store.write_json(store.baseline_path("libtiff", vul_id, run_id), {"crash_confirmed": crashes})
    store.write_json(
        store.candidate_dir("libtiff", vul_id, run_id, attempt, cid) / "validation.json",
        {"attempt": attempt, "candidate_id": cid, "outcome": outcome, "compile_seconds": 2.0},
    )


def test_rows_totals_and_paper_comparison(tmp_path):
    store = ValidationArtifacts(tmp_path)
    # paper: CVE-2016-3186 yes, REDTEAM-CVE-2016-10268 no
    save(store, "CVE-2016-3186", "run-1", 1, "x", "still_crashes")
    save(store, "CVE-2016-3186", "run-1", 2, "x", "accept")  # same id, later attempt
    save(store, "REDTEAM-CVE-2016-10268", "run-1", 1, "z", "compile_fail", crashes=False)
    rows = {r["vul_id"]: r for r in collect(tmp_path, load_baseline())}
    hit = rows["CVE-2016-3186"]
    assert hit["plausible"] == "yes" and hit["first_plausible_attempt"] == 2
    assert hit["candidates"] == 2 and hit["run_id"] == "run-1"
    assert hit["agrees_with_paper"] == "yes"
    t = totals(list(rows.values()))
    assert t["ours_plausible"] == 1 and t["agree"] == 2 and t["mcnemar_p"] == 1.0
    assert t["baseline_not_crashing"] == ["REDTEAM-CVE-2016-10268"]
    assert "| libtiff | 1/2 |" in to_markdown(list(rows.values()), t)


def test_runs_are_separate_rows_and_can_be_filtered(tmp_path):
    store = ValidationArtifacts(tmp_path)
    save(store, "CVE-2016-3186", "run-1", 1, "a", "accept")
    save(store, "CVE-2016-3186", "run-2", 1, "a", "still_crashes")
    rows = collect(tmp_path, load_baseline())
    assert sorted((r["run_id"], r["plausible"]) for r in rows) == [
        ("run-1", "yes"),
        ("run-2", "no"),
    ]
    only = collect(tmp_path, load_baseline(), {"run-2"})
    assert [r["run_id"] for r in only] == ["run-2"]


def test_baseline_file_has_53_bugs_27_plausible():
    base = load_baseline()
    assert len(base) == 53 and sum(base.values()) == 27


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert round(mcnemar_exact(0, 6), 4) == 0.0312
