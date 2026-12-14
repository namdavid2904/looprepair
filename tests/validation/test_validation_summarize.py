from looprepair.validation.artifacts import ValidationArtifacts
from looprepair.validation.summarize import (
    collect,
    load_table2,
    mcnemar_exact,
    to_markdown,
    totals,
)

# Table 2: CVE-2016-3186 correct, CVE-2017-7595 correct, CVE-2016-5314 none


def save(store, vul_id, run_id, attempt, cid, outcome, status="crash"):
    store.write_json(store.baseline_path("libtiff", vul_id, run_id), {"status": status})
    store.write_json(
        store.candidate_dir("libtiff", vul_id, run_id, attempt, cid) / "validation.json",
        {"attempt": attempt, "candidate_id": cid, "outcome": outcome},
    )


def rows_by_bug(tmp_path, run_ids=None):
    return {r["vul_id"]: r for r in collect(tmp_path, load_table2(), run_ids)}


def test_evaluable_rows_and_paper_comparison(tmp_path):
    store = ValidationArtifacts(tmp_path)
    save(store, "CVE-2016-3186", "run-1", 1, "x", "still_crashes")
    save(store, "CVE-2016-3186", "run-1", 2, "x", "accept")
    save(store, "CVE-2016-5314", "run-1", 1, "z", "compile_fail")
    rows = rows_by_bug(tmp_path)
    assert rows["CVE-2016-3186"]["evaluable"] == "yes"
    assert rows["CVE-2016-3186"]["first_plausible_attempt"] == 2
    assert rows["CVE-2016-3186"]["agrees_with_paper"] == "yes"
    assert rows["CVE-2016-5314"]["paper_result"] == "none"
    assert rows["CVE-2016-5314"]["agrees_with_paper"] == "yes"
    t = totals(list(rows.values()))
    assert t["evaluable"] == 2 and t["ours_plausible"] == 1 and t["agree"] == 2
    assert "| libtiff | 1/2 |" in to_markdown(list(rows.values()), t)


def test_invalid_evidence_is_excluded_from_totals_and_mcnemar(tmp_path):
    store = ValidationArtifacts(tmp_path)
    save(store, "CVE-2016-3186", "run-1", 1, "a", "error", status="no_crash")
    save(store, "CVE-2017-7595", "run-1", 1, "b", "error")  # lab error, nothing plausible
    save(store, "CVE-2016-5314", "run-1", 1, "c", "accept", status="timeout")
    save(store, "CVE-2016-9273", "run-1", 1, "d", "accept")  # 53-list only, not in Table 2
    save(store, "CVE-2017-7599", "run-1", 1, "e", "accept")
    (store.validation_dir("libtiff", "CVE-2017-7599", "run-1") / "contaminated.json").write_text(
        "{}"
    )
    rows = rows_by_bug(tmp_path)
    reasons = {k: r["excluded_reason"] for k, r in rows.items()}
    assert reasons == {
        "CVE-2016-3186": "invalid_baseline:no_crash",
        "CVE-2017-7595": "lab_error",
        "CVE-2016-5314": "invalid_baseline:timeout",
        "CVE-2016-9273": "not_in_table2",
        "CVE-2017-7599": "contaminated",
    }
    t = totals(list(rows.values()))
    assert t["evaluable"] == 0 and t["ours_plausible"] == 0
    assert t["paper_yes_ours_no"] == t["paper_no_ours_yes"] == 0 and t["mcnemar_p"] == 1.0


def test_lab_error_does_not_exclude_a_run_that_found_a_patch(tmp_path):
    store = ValidationArtifacts(tmp_path)
    save(store, "CVE-2016-3186", "run-1", 1, "a", "error")
    save(store, "CVE-2016-3186", "run-1", 2, "b", "accept")
    assert rows_by_bug(tmp_path)["CVE-2016-3186"]["evaluable"] == "yes"


def test_runs_are_separate_rows_and_can_be_filtered(tmp_path):
    store = ValidationArtifacts(tmp_path)
    save(store, "CVE-2016-3186", "run-1", 1, "a", "accept")
    save(store, "CVE-2016-3186", "run-2", 1, "a", "still_crashes")
    rows = collect(tmp_path, load_table2())
    assert sorted((r["run_id"], r["plausible"]) for r in rows) == [
        ("run-1", "yes"),
        ("run-2", "no"),
    ]
    assert [r["run_id"] for r in collect(tmp_path, load_table2(), {"run-2"})] == ["run-2"]


def test_table2_manifest_matches_the_paper():
    t2 = load_table2()
    assert len(t2) == 40
    assert sum(v in ("plausible", "correct") for v in t2.values()) == 27
    assert sum(v == "correct" for v in t2.values()) == 15


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert round(mcnemar_exact(0, 6), 4) == 0.0312
