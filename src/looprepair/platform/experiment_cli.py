"""Offline entry point for planning, mock runs, importing evidence, and reports."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
from contextlib import closing
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from looprepair.platform.campaign import Campaign
from looprepair.platform.experiment_metrics import summarize
from looprepair.platform.experiments import CaseKey, Experiment, Mode, Plan, load_plan
from looprepair.platform.observations import Observation, mock_observation
from looprepair.platform.reviews import FixReference, Verdict, decisions, packets


def atomic_write(path: Path, text: str) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as stream:
        temp = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            stream.close()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def write_json(root: Path, name: str, payload: object) -> None:
    atomic_write(root / name, json.dumps(payload, indent=2, allow_nan=False) + "\n")


def _csv_value(key: str, value: object) -> object:
    if key in {"paper", "artifacts"}:
        return json.dumps(value)
    # Shared run IDs can start with spreadsheet formula markers.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_reports(
    root: Path,
    campaign: Campaign,
    fixes: dict[str, FixReference],
    reviews: list[Verdict],
) -> None:
    with campaign.snapshot():
        seen = campaign.observations()
        review_packets = packets(campaign.plan.run_id, seen, fixes)
        review_decisions = decisions(review_packets, reviews)
        rows, summary = summarize(
            campaign.plan, campaign.mode, seen, review_packets, review_decisions
        )
        write_json(root, "plan.json", campaign.plan.model_dump(mode="json"))
        write_json(
            root,
            "observations.json",
            {slot: data.model_dump(mode="json", exclude_unset=True) for slot, data in seen.items()},
        )
        write_json(
            root,
            "review-packets.json",
            [packet.model_dump(mode="json") for packet in review_packets.values()],
        )
        write_json(
            root,
            "review-decisions.json",
            {
                review_id: {"status": result.status, "verdict": result.verdict}
                for review_id, result in review_decisions.items()
            },
        )
        write_json(root, "summary.json", summary)
        csv_rows = [{key: _csv_value(key, value) for key, value in row.items()} for row in rows]
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=list(csv_rows[0]))
        writer.writeheader()
        writer.writerows(csv_rows)
        atomic_write(root / "cases.csv", stream.getvalue())
        atomic_write(root / "summary.md", markdown_summary(summary))


def markdown_summary(summary: dict) -> str:
    lines = [
        f"# LoopRepair experiment {summary['experiment_id']}",
        "",
        f"Mode **{summary['mode']}**.",
        (
            "Contains imported records with producer-supplied provenance."
            if summary["recorded_evidence_present"]
            else "Empirical results are unavailable."
        ),
        "",
        "| Evaluation | Scheduled | Attempted | Completed | Plausible | Blocked | "
        "Failed | Timed out |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    groups = {
        "Smoke (RQ1 replication check)": summary["smoke"],
        "Plausibility (RQ1)": summary["plausible"],
        **{f"Ablation (RQ3), {arm}": counts for arm, counts in summary["ablation"].items()},
        **{
            f"Runner comparison (RQ4), {arm}": counts
            for arm, counts in summary["runners"]["case_outcomes"].items()
        },
    }
    for label, counts in groups.items():
        values = (
            counts[key]
            for key in (
                "scheduled",
                "attempted",
                "completed",
                "plausible",
                "blocked",
                "failed",
                "timed_out",
            )
        )
        lines.append(
            "| "
            + " | ".join((label, *("—" if value is None else str(value) for value in values)))
            + " |"
        )
    correctness = summary["correctness"]
    comparison = summary["runners"]
    agreements = summary["smoke"]["comparison"]
    lines.extend(
        [
            "",
            "## Correctness (RQ2)",
            "",
            f"Resolved plausible cases — {correctness['resolved_cases']} "
            f"of {correctness['eligible_cases']}.",
            f"Pending cases — {correctness['pending_cases']}. "
            f"Disputed cases — {correctness['disputed_cases']}.",
            f"Adjudicated cases — {correctness['adjudicated_cases']}.",
            "",
            "## Matched evidence",
            "",
            f"Smoke agreements — {agreements.get('agreement', 0)}. "
            f"Disagreements — {agreements.get('disagreement', 0)}. "
            f"Unavailable comparisons — "
            f"{agreements.get('unavailable', 0) + agreements.get('reference-missing', 0)}.",
            f"Comparable steady-state runner cases — {len(comparison['comparable_cases'])}.",
            "See the JSON summary for paired metrics, review agreement, and coverage.",
            "",
        ]
    )
    lines.extend(
        [
            "## Ablation (RQ3)",
            "",
            "| Variant | Correctness assessed | Change in correct cases vs. full |",
            "| --- | ---: | ---: |",
        ]
    )
    for arm, counts in summary["ablation"].items():
        delta = counts["correct_case_change_vs_full"]
        lines.append(
            f"| {arm} | {counts['correctness_assessed_cases']} of {counts['scheduled']} | "
            f"{'—' if delta is None else f'{delta:+d}'} |"
        )
    lines.extend(
        [
            "",
            "## Runner comparison (RQ4)",
            "",
            f"Recorded steady-state observations without actual-model attestation — "
            f"{comparison['steady_model_unverified']}. "
            "These observations are excluded from pairing.",
            "",
            "| Paired metric | Cases with data | Team | Upstream |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for label, key in (
        ("Median case time (seconds)", "median_case_seconds"),
        ("Median setup time (seconds)", "median_setup_seconds"),
        ("Total LLM calls", "total_llm_calls"),
        ("Total input tokens", "total_input_tokens"),
        ("Total output tokens", "total_output_tokens"),
        ("Estimated cost (millionths of USD)", "total_estimated_cost_microdollars"),
    ):
        metric = comparison[key]
        team = "—" if metric["team"] is None else f"{metric['team']:.6g}"
        upstream = "—" if metric["upstream"] is None else f"{metric['upstream']:.6g}"
        lines.append(f"| {label} | {metric['n']} | {team} | {upstream} |")
    lines.append("")
    return "\n".join(lines)


def collect_evidence(
    campaign: Campaign,
    plan: Plan,
    allowed: set[Experiment],
    files: list[Path],
    limit: int | None,
) -> int:
    selected = {item.key: item for item in plan.work if item.experiment in allowed}
    if campaign.mode == Mode.DRY_RUN:
        return 0
    if campaign.mode == Mode.MOCK:
        seen = campaign.observations()
        pending = [item for slot, item in selected.items() if slot not in seen]
        for item in pending[:limit]:
            campaign.record(item, mock_observation(plan, item))
        return 0

    failures = 0
    imported = 0
    for index, path in enumerate(files, start=1):
        try:
            observation = Observation.model_validate_json(path.read_bytes())
            item = selected.get(observation.slot)
            if item is None:
                raise ValueError("evidence slot is outside the selected experiment plan")
            imported += campaign.record(item, observation)
            if imported == limit:
                break
        except ValidationError as error:
            # Imported strings (including arbitrary keys) may contain private data.
            schema_error = any(
                detail["type"] in {"report_schema_missing", "report_schema_unsupported"}
                for detail in error.errors(include_input=False, include_context=False)
            )
            explanation = (
                " Reports must explicitly declare schema_version 2." if schema_error else ""
            )
            print(
                f"Evidence file {index} failed validation ({error.error_count()} errors)."
                f"{explanation}",
                file=sys.stderr,
            )
            failures += 1
        except OSError:
            print(f"Evidence file {index} could not be read.", file=sys.stderr)
            failures += 1
        except ValueError as error:
            print(f"Evidence file {index} rejected. {error}", file=sys.stderr)
            failures += 1
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("experiments/phase1.toml"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--git-commit", help="Pin the implementation revision recorded by this campaign"
    )
    parser.add_argument("--output", type=Path, default=Path("experiments/out"))
    parser.add_argument("--mode", type=Mode, choices=list(Mode), default=Mode.DRY_RUN)
    parser.add_argument("--experiment", type=Experiment, choices=list(Experiment), action="append")
    parser.add_argument("--evidence", type=Path, action="append", default=[])
    parser.add_argument("--fixes", type=Path)
    parser.add_argument("--reviews", type=Path, action="append", default=[])
    parser.add_argument("--limit", type=int)
    args = parser.parse_args(argv)
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    if args.evidence and args.mode != Mode.IMPORT:
        parser.error("--evidence requires --mode import")
    if args.mode == Mode.DRY_RUN and (args.fixes or args.reviews):
        parser.error("review material requires a mock or import campaign")
    try:
        commit = (
            args.git_commit
            or subprocess.check_output(
                ["git", "rev-parse", "HEAD"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        )
        plan = load_plan(args.config, args.run_id, commit)
        if args.mode == Mode.IMPORT:
            plan.conditions.require_pinned_image()
        fixes = (
            TypeAdapter(dict[CaseKey, FixReference]).validate_json(args.fixes.read_bytes())
            if args.fixes
            else {}
        )
        reviews = [
            review
            for path in args.reviews
            for review in TypeAdapter(list[Verdict]).validate_json(path.read_bytes())
        ]
        root = args.output / plan.run_id
        root.mkdir(parents=True, exist_ok=True)
        selected = set(args.experiment or Experiment)
        with closing(Campaign(root / "campaign.sqlite3", plan, args.mode)) as campaign:
            failures = collect_evidence(campaign, plan, selected, args.evidence, args.limit)
            write_reports(root, campaign, fixes, reviews)
    except ValidationError as error:
        print(f"Invalid campaign or review schema ({error.error_count()} errors).", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, subprocess.SubprocessError, tomllib.TOMLDecodeError):
        print(
            "Could not read campaign inputs, resolve Git HEAD, or write campaign outputs.",
            file=sys.stderr,
        )
        return 2
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(f"Wrote {args.mode} reports to {root}")
    return 2 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
