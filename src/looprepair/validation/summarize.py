"""Validation sanity table: is our validation evidence usable, and does it agree with the paper?

    python -m looprepair.validation.summarize runs --run-id RUN \\
        --out results/validation_summary

This is a check on the validation evidence, not the final experiment metrics:
those come from the platform evaluation suite (PR #3), which imports the same
validation.json records. Use this table to spot bad baselines, lab errors and
disagreements before importing.

Rows: one per (project, vul_id, run_id). A row only counts toward the totals
and the McNemar test when it is evaluable:
  * the unpatched PoV crashed (baseline status "crash"),
  * the source tree was never left contaminated,
  * the run is complete: a plausible patch was found, or every candidate got a
    program-level outcome (no lab errors),
  * the case is one of the 40 cases evaluated in the paper's Table 2
    (data/table2_looprepair.csv, transcribed in PR #3's case manifest).
"""

from __future__ import annotations

import argparse
import csv
import math
from collections import Counter, defaultdict
from pathlib import Path

from looprepair.contracts.models import ValidateOutcome
from looprepair.validation.artifacts import ValidationArtifacts

TABLE2 = Path(__file__).parent / "data" / "table2_looprepair.csv"
PROGRAM_OUTCOMES = {"accept", "compile_fail", "still_crashes", "timeout"}

COLUMNS = [
    "project",
    "vul_id",
    "run_id",
    "baseline_status",
    "contaminated",
    "candidates",
    "attempts",
    "plausible",
    "first_plausible_attempt",
    *[o.value for o in ValidateOutcome],
    "compile_seconds",
    "test_seconds",
    "paper_result",
    "paper_plausible",
    "evaluable",
    "excluded_reason",
    "agrees_with_paper",
]


def load_table2(path: Path = TABLE2) -> dict[tuple[str, str], str]:
    """(project, vul_id) -> none | plausible | correct (LoopRepair, 3 iterations)."""
    with open(path, newline="", encoding="utf-8") as fh:
        return {(r["project"], r["vul_id"]): r["paper_result"] for r in csv.DictReader(fh)}


def exclusion(row: dict, records: list[dict]) -> str:
    if row["baseline_status"] != "crash":
        return f"invalid_baseline:{row['baseline_status'] or 'missing'}"
    if row["contaminated"] == "yes":
        return "contaminated"
    if row["plausible"] == "no" and any(r["outcome"] not in PROGRAM_OUTCOMES for r in records):
        return "lab_error"
    if not row["paper_result"]:
        return "not_in_table2"
    return ""


def collect(
    runs_root: str | Path,
    table2: dict[tuple[str, str], str],
    run_ids: set[str] | None = None,
) -> list[dict]:
    store, rows = ValidationArtifacts(runs_root), []
    for project, vul_id, run_id in store.iter_runs():
        if run_ids and run_id not in run_ids:
            continue
        records = list(store.iter_validations(project, vul_id, run_id))
        if not records:
            continue
        counts = Counter(r["outcome"] for r in records)
        accepted = [r for r in records if r["outcome"] == ValidateOutcome.ACCEPT]
        vdir = store.validation_dir(project, vul_id, run_id)
        base = store.read_json(store.baseline_path(project, vul_id, run_id)) or {}
        paper = table2.get((project, vul_id), "")
        row = {
            "project": project,
            "vul_id": vul_id,
            "run_id": run_id,
            "baseline_status": base.get("status", ""),
            "contaminated": _yn((vdir / "contaminated.json").exists()),
            "candidates": len(records),
            "attempts": max(r.get("attempt", 0) for r in records),
            "plausible": _yn(bool(accepted)),
            "first_plausible_attempt": min(r["attempt"] for r in accepted) if accepted else "",
            **{o.value: counts.get(o.value, 0) for o in ValidateOutcome},
            "compile_seconds": round(sum(r.get("compile_seconds", 0) for r in records), 1),
            "test_seconds": round(sum(r.get("test_seconds", 0) for r in records), 1),
            "paper_result": paper,
            "paper_plausible": _yn(paper in ("plausible", "correct")) if paper else "",
        }
        row["excluded_reason"] = exclusion(row, records)
        row["evaluable"] = _yn(not row["excluded_reason"])
        row["agrees_with_paper"] = (
            _yn(row["paper_plausible"] == row["plausible"]) if row["evaluable"] == "yes" else ""
        )
        rows.append(row)
    return rows


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value. b = paper yes/ours no, c = paper no/ours yes."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def totals(rows: list[dict]) -> dict:
    ok = [r for r in rows if r["evaluable"] == "yes"]
    b = sum(r["paper_plausible"] == "yes" and r["plausible"] == "no" for r in ok)
    c = sum(r["paper_plausible"] == "no" and r["plausible"] == "yes" for r in ok)
    by_project: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in ok:
        by_project[r["project"]][0] += r["plausible"] == "yes"
        by_project[r["project"]][1] += 1
    return {
        "rows": len(rows),
        "evaluable": len(ok),
        "excluded": dict(Counter(r["excluded_reason"] for r in rows if r["excluded_reason"])),
        "ours_plausible": sum(r["plausible"] == "yes" for r in ok),
        "paper_plausible_same_cases": sum(r["paper_plausible"] == "yes" for r in ok),
        "agree": sum(r["agrees_with_paper"] == "yes" for r in ok),
        "paper_yes_ours_no": b,
        "paper_no_ours_yes": c,
        "mcnemar_p": round(mcnemar_exact(b, c), 4),
        "by_project": dict(sorted(by_project.items())),
    }


def to_markdown(rows: list[dict], t: dict) -> str:
    excluded = ", ".join(f"{k}: {v}" for k, v in sorted(t["excluded"].items())) or "none"
    lines = [
        "# Validation check (not the final experiment metrics; see PR #3)",
        "",
        f"- Rows: **{t['rows']}** · evaluable: **{t['evaluable']}** · excluded: {excluded}",
        f"- Plausible (ours, evaluable): **{t['ours_plausible']}** · "
        f"paper on the same cases: **{t['paper_plausible_same_cases']}**",
        f"- Agreement with paper: **{t['agree']}/{t['evaluable']}**",
        f"- Disagreements: paper yes/ours no = {t['paper_yes_ours_no']}, "
        f"paper no/ours yes = {t['paper_no_ours_yes']} · exact McNemar p = {t['mcnemar_p']}",
        "",
        "| Project | Plausible / evaluable |",
        "|---|---|",
    ]
    lines += [f"| {p} | {yes}/{n} |" for p, (yes, n) in t["by_project"].items()]
    lines += [
        "",
        "| Project | Bug | Run | Baseline | Ours | Paper | Agree | Excluded |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['project']} | {r['vul_id']} | {r['run_id']} | {r['baseline_status'] or '?'} "
            f"| {r['plausible']} | {r['paper_result'] or '-'} | {r['agrees_with_paper'] or '-'} "
            f"| {r['excluded_reason'] or '-'} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validation sanity table")
    ap.add_argument("runs_root", help="runs folder (<project>/<vul_id>/<run_id>/validation/)")
    ap.add_argument(
        "--run-id",
        action="append",
        help="only these run ids (repeatable); use one run per case for the paper comparison",
    )
    ap.add_argument("--table2", type=Path, default=TABLE2)
    ap.add_argument("--out", default="results/validation_summary", help="path without extension")
    args = ap.parse_args(argv)

    rows = collect(args.runs_root, load_table2(args.table2), set(args.run_id or []))
    t = totals(rows)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out.with_suffix(".csv"), "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    md = to_markdown(rows, t)
    out.with_suffix(".md").write_text(md, encoding="utf-8")
    print(md)
    return 0


def _yn(value: bool) -> str:
    return "yes" if value else "no"


if __name__ == "__main__":
    raise SystemExit(main())
