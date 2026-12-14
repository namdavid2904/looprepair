"""Turn saved validation artifacts into the evaluation table.

    python -m looprepair.validation.summarize runs --run-id RUN \\
        --out results/validation_summary

Writes <out>.csv and <out>.md: one row per (bug, run_id), our plausible yes/no next to
the paper's (data/paper_baseline.csv: the 27 of 53 bugs with a released
plausible patch in upstream generated_patches/), plus totals, per-project
counts, and an exact McNemar test on the paired paper-vs-ours outcomes.
"""

from __future__ import annotations

import argparse
import csv
import math
from collections import Counter, defaultdict
from pathlib import Path

from looprepair.contracts.models import ValidateOutcome
from looprepair.validation.artifacts import ValidationArtifacts

DEFAULT_BASELINE = Path(__file__).parent / "data" / "paper_baseline.csv"

COLUMNS = [
    "project",
    "vul_id",
    "run_id",
    "baseline_crash_confirmed",
    "candidates",
    "attempts",
    "plausible",
    "first_plausible_attempt",
    *[o.value for o in ValidateOutcome],
    "compile_seconds",
    "test_seconds",
    "paper_plausible",
    "agrees_with_paper",
]


def load_baseline(path: Path = DEFAULT_BASELINE) -> dict[tuple[str, str], bool]:
    with open(path, newline="", encoding="utf-8") as fh:
        return {
            (r["project"], r["vul_id"]): r["paper_plausible"] == "yes" for r in csv.DictReader(fh)
        }


def collect(
    runs_root: str | Path,
    baseline: dict[tuple[str, str], bool],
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
        base = store.read_json(store.baseline_path(project, vul_id, run_id)) or {}
        paper, ours = baseline.get((project, vul_id)), bool(accepted)
        rows.append(
            {
                "project": project,
                "vul_id": vul_id,
                "run_id": run_id,
                "baseline_crash_confirmed": _yn(base.get("crash_confirmed")),
                "candidates": len(records),
                "attempts": max(r.get("attempt", 0) for r in records),
                "plausible": _yn(ours),
                "first_plausible_attempt": min(r["attempt"] for r in accepted) if accepted else "",
                **{o.value: counts.get(o.value, 0) for o in ValidateOutcome},
                "compile_seconds": round(sum(r.get("compile_seconds", 0) for r in records), 1),
                "test_seconds": round(sum(r.get("test_seconds", 0) for r in records), 1),
                "paper_plausible": _yn(paper),
                "agrees_with_paper": "" if paper is None else _yn(paper == ours),
            }
        )
    return rows


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value. b = paper yes/ours no, c = paper no/ours yes."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def totals(rows: list[dict]) -> dict:
    paired = [r for r in rows if r["paper_plausible"]]
    b = sum(r["paper_plausible"] == "yes" and r["plausible"] == "no" for r in paired)
    c = sum(r["paper_plausible"] == "no" and r["plausible"] == "yes" for r in paired)
    by_project: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        by_project[r["project"]][0] += r["plausible"] == "yes"
        by_project[r["project"]][1] += 1
    return {
        "bugs_run": len(rows),
        "ours_plausible": sum(r["plausible"] == "yes" for r in rows),
        "paper_plausible_same_bugs": sum(r["paper_plausible"] == "yes" for r in paired),
        "agree": sum(r["agrees_with_paper"] == "yes" for r in paired),
        "paired": len(paired),
        "paper_yes_ours_no": b,
        "paper_no_ours_yes": c,
        "mcnemar_p": round(mcnemar_exact(b, c), 4),
        "baseline_not_crashing": [
            r["vul_id"] for r in rows if r["baseline_crash_confirmed"] == "no"
        ],
        "by_project": dict(sorted(by_project.items())),
    }


def to_markdown(rows: list[dict], t: dict) -> str:
    lines = [
        "# Validation summary",
        "",
        f"- Bugs run: **{t['bugs_run']}**",
        f"- Plausible (ours): **{t['ours_plausible']}** · "
        f"paper on the same bugs: **{t['paper_plausible_same_bugs']}**",
        f"- Agreement with paper: **{t['agree']}/{t['paired']}**",
        f"- Disagreements: paper yes/ours no = {t['paper_yes_ours_no']}, "
        f"paper no/ours yes = {t['paper_no_ours_yes']} · exact McNemar p = {t['mcnemar_p']}",
    ]
    if t["baseline_not_crashing"]:
        lines.append(
            "- Unpatched PoV did not crash (exclude or explain): "
            + ", ".join(t["baseline_not_crashing"])
        )
    lines += ["", "| Project | Plausible / run |", "|---|---|"]
    lines += [f"| {p} | {ok}/{n} |" for p, (ok, n) in t["by_project"].items()]
    lines += [
        "",
        "| Project | Bug | Run | Ours | Paper | Agree | Candidates | First plausible attempt |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['project']} | {r['vul_id']} | {r['run_id']} | {r['plausible']} "
            f"| {r['paper_plausible'] or '?'} "
            f"| {r['agrees_with_paper'] or '?'} | {r['candidates']} "
            f"| {r['first_plausible_attempt'] or '-'} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Summarize validation artifacts")
    ap.add_argument("runs_root", help="runs folder (<project>/<vul_id>/<run_id>/validation/)")
    ap.add_argument(
        "--run-id",
        action="append",
        help="only these run ids (repeatable); use one run per bug for the paper comparison",
    )
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--out", default="results/validation_summary", help="path without extension")
    args = ap.parse_args(argv)

    rows = collect(args.runs_root, load_baseline(args.baseline), set(args.run_id or []))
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


def _yn(value: bool | None) -> str:
    return "" if value is None else ("yes" if value else "no")


if __name__ == "__main__":
    raise SystemExit(main())
