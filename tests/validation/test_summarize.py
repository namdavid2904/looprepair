from looprepair.validation.artifacts import ArtifactStore
from looprepair.validation.summarize import (
    collect,
    load_baseline,
    mcnemar_exact,
    to_markdown,
    totals,
)


def save(store, project, vul_id, attempt, cid, outcome, crashes=True):
    case = store.case_dir(project, vul_id)
    store.write_json(case / "baseline.json", {"crash_confirmed": crashes})
    store.write_json(
        store.candidate_dir(project, vul_id, cid) / "validation.json",
        {"attempt": attempt, "candidate_id": cid, "outcome": outcome, "compile_seconds": 2.0},
    )


def test_rows_totals_and_paper_comparison(tmp_path):
    store = ArtifactStore(tmp_path)
    # paper: CVE-2016-3186 yes, REDTEAM-CVE-2016-10268 no
    save(store, "libtiff", "CVE-2016-3186", 1, "a1-x", "still_crashes")
    save(store, "libtiff", "CVE-2016-3186", 2, "a2-y", "accept")
    save(store, "libtiff", "REDTEAM-CVE-2016-10268", 1, "a1-z", "compile_fail", crashes=False)
    rows = {r["vul_id"]: r for r in collect(tmp_path, load_baseline())}
    hit = rows["CVE-2016-3186"]
    assert hit["plausible"] == "yes" and hit["first_plausible_attempt"] == 2
    assert hit["agrees_with_paper"] == "yes" and hit["candidates"] == 2
    t = totals(list(rows.values()))
    assert t["ours_plausible"] == 1 and t["agree"] == 2 and t["mcnemar_p"] == 1.0
    assert t["baseline_not_crashing"] == ["REDTEAM-CVE-2016-10268"]
    assert "| libtiff | 1/2 |" in to_markdown(list(rows.values()), t)


def test_baseline_file_has_53_bugs_27_plausible():
    base = load_baseline()
    assert len(base) == 53 and sum(base.values()) == 27


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert round(mcnemar_exact(0, 6), 4) == 0.0312
