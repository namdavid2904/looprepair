"""Derived measurements. Null fields denote unavailable evidence."""

from __future__ import annotations

from collections import Counter, defaultdict
from statistics import median

from looprepair.contracts.models import ValidateOutcome
from looprepair.platform.experiments import PAPER_SYSTEMS, Experiment, Mode, PaperOutcome, Plan
from looprepair.platform.observations import Observation, Status, reference_agreement
from looprepair.platform.reviews import Decision, ReviewPacket, review_summary


def case_counts(rows: list[dict]) -> dict:
    statuses = Counter(row["status"] for row in rows)
    completed = statuses[Status.COMPLETED]
    return {
        "scheduled": len(rows),
        "attempted": sum(row["attempted"] for row in rows),
        **{status.value: statuses[status] for status in Status},
        "plausible": sum(row["plausible"] is True for row in rows) if completed else None,
        "unsuccessful": sum(row["plausible"] is False for row in rows) if completed else None,
    }


def by_project(rows: list[dict]) -> dict:
    projects = defaultdict(list)
    for row in rows:
        projects[row["project"]].append(row)
    return {project: case_counts(members) for project, members in sorted(projects.items())}


def paired_measure(pairs: list[tuple[dict, dict]], field: str, aggregate) -> dict:
    values = [
        (left[field], right[field])
        for left, right in pairs
        if left[field] is not None and right[field] is not None
    ]
    return {
        "n": len(values),
        "team": aggregate([left for left, _ in values]) if values else None,
        "upstream": aggregate([right for _, right in values]) if values else None,
    }


def compare_runners(rows: list[dict]) -> dict:
    steady = [row for row in rows if row["trial"] == "steady"]
    recovery = [row for row in rows if row["trial"] == "recovery"]
    eligible = [
        row
        for row in steady
        if row["plausible"] is not None
        and row["analysis_cache_hit"] is False
        and row["resumed"] is False
        and not row["steady_model_unverified"]
    ]
    by_key = {(row["case_key"], row["arm"]): row for row in eligible}
    upstream_versions = {
        (row["runner"], row["adapter_revision"]) for row in eligible if row["arm"] == "upstream"
    }
    pairs = []
    if len(upstream_versions) == 1:
        for case in sorted({row["case_key"] for row in eligible}):
            team, upstream = by_key.get((case, "team")), by_key.get((case, "upstream"))
            if team is not None and upstream is not None:
                pairs.append((team, upstream))
    recoveries = {}
    for arm in ("team", "upstream"):
        arm_rows = [row for row in recovery if row["arm"] == arm]
        outcomes = Counter(row["resume_outcome"] or "unavailable" for row in arm_rows)
        repeated = [row["repeated_work"] for row in arm_rows if row["repeated_work"] is not None]
        recoveries[arm] = {
            "outcomes": dict(outcomes),
            "repeated_work": {"n": len(repeated), "total": sum(repeated) if repeated else None},
        }
    return {
        "comparison_status": (
            "mixed_upstream_versions"
            if len(upstream_versions) > 1
            else "paired_observations"
            if pairs
            else "unavailable"
        ),
        "comparable_cases": [team["case_key"] for team, _ in pairs],
        "steady_cache_unverified": sum(
            row["report_run_id"] is not None and row["analysis_cache_hit"] is None for row in steady
        ),
        "steady_model_unverified": sum(row["steady_model_unverified"] for row in steady),
        "case_outcomes": {
            arm: case_counts([row for row in steady if row["arm"] == arm])
            for arm in ("team", "upstream")
        },
        "median_case_seconds": paired_measure(pairs, "elapsed_seconds", median),
        "median_setup_seconds": paired_measure(pairs, "setup_seconds", median),
        "total_llm_calls": paired_measure(pairs, "llm_calls", sum),
        "total_input_tokens": paired_measure(pairs, "input_tokens", sum),
        "total_output_tokens": paired_measure(pairs, "output_tokens", sum),
        "total_estimated_cost_microdollars": paired_measure(
            pairs, "estimated_cost_microdollars", sum
        ),
        "plausible": paired_measure(pairs, "plausible", sum),
        "outcome_agreements": (
            sum(left["plausible"] == right["plausible"] for left, right in pairs) if pairs else None
        ),
        "recovery": recoveries,
    }


def published_comparisons(rows: list[dict], field: str, *, correctness: bool) -> dict:
    result = {}
    for system in PAPER_SYSTEMS:
        pairs = [
            (row[field], row["paper"][system])
            for row in rows
            if row[field] is not None and row["paper"].get(system) is not None
        ]
        target = (
            {PaperOutcome.CORRECT}
            if correctness
            else {PaperOutcome.CORRECT, PaperOutcome.PLAUSIBLE}
        )
        result[system] = {
            "n": len(pairs),
            "team": sum(value for value, _ in pairs) if pairs else None,
            "published": sum(value in target for _, value in pairs) if pairs else None,
        }
    return result


def correctness_counts(rows: list[dict], candidate_decisions: list[Decision]) -> dict:
    summary = review_summary(candidate_decisions)
    eligible = [row for row in rows if row["plausible"] is True]
    resolved = [row for row in eligible if row["correct"] is not None]
    return {
        **summary,
        "eligible_cases": len(eligible),
        "resolved_cases": len(resolved),
        "pending_cases": sum(row["review_status"] == "pending" for row in eligible),
        "disputed_cases": sum(row["review_status"] == "disputed" for row in eligible),
        "reviewed_cases": sum(row["review_status"] == "reviewed" for row in eligible),
        "adjudicated_cases": sum(row["review_status"] == "adjudicated" for row in eligible),
        "correct_cases": sum(row["correct"] for row in resolved) if resolved else None,
        "unlisted_candidate_cases": sum(not row["candidate_list_complete"] for row in eligible),
    }


def ablation_summary(rows: list[dict]) -> dict:
    arms = defaultdict(list)
    for row in rows:
        arms[row["arm"]].append(row)
    result = {}
    for arm, members in arms.items():
        counts = case_counts(members)
        assessed = sum(row["correct"] is not None for row in members)
        result[arm] = {
            **counts,
            "correctness_assessed_cases": assessed,
            "correct_cases": sum(row["correct"] is True for row in members) if assessed else None,
            "correctness_complete": assessed == counts["scheduled"],
        }
    full = result["full"]
    full_by_case = {row["case_key"]: row for row in arms["full"]}
    for arm, summary in result.items():
        pairs = [
            (row, full_by_case[row["case_key"]])
            for row in arms[arm]
            if row["plausible"] is not None
            and full_by_case[row["case_key"]]["plausible"] is not None
        ]
        summary["paired_plausibility"] = {
            "n": len(pairs),
            "arm": sum(row["plausible"] for row, _ in pairs) if pairs else None,
            "full": sum(row["plausible"] for _, row in pairs) if pairs else None,
        }
        delta = (
            summary["correct_cases"] - full["correct_cases"]
            if summary["correctness_complete"] and full["correctness_complete"]
            else None
        )
        summary["correct_case_change_vs_full"] = delta
        summary["absolute_correct_case_change_vs_full"] = abs(delta) if delta is not None else None
    return result


def _review_state(data: Observation | None, reviews: list[Decision]) -> tuple[str, bool | None]:
    if data is None or data.plausible is not True:
        return "ineligible", data.plausible if data else None
    if any(review.status == "disputed" for review in reviews):
        return "disputed", None
    if (
        not data.candidate_list_complete
        or not reviews
        or any(review.verdict is None for review in reviews)
    ):
        return "pending", None
    status = (
        "adjudicated" if any(review.status == "adjudicated" for review in reviews) else "reviewed"
    )
    return status, any(review.verdict == "correct" for review in reviews)


def summarize(
    plan: Plan,
    mode: Mode,
    observations: dict[str, Observation],
    packets: dict[str, ReviewPacket],
    reviews: dict[str, Decision],
) -> tuple[list[dict], dict]:
    decisions_by_slot: dict[str, list[Decision]] = defaultdict(list)
    for review_id, packet in packets.items():
        decisions_by_slot[packet.slot].append(reviews[review_id])
    rows = []
    for item in plan.work:
        data = observations.get(item.key)
        report = data.report if data else None
        status = (
            data.status if data else (Status.BLOCKED if mode == Mode.IMPORT else Status.PLANNED)
        )
        outcome = report.final_outcome if report else None
        review_status, correct = (
            _review_state(data, decisions_by_slot[item.key])
            if item.experiment in {Experiment.PLAUSIBLE, Experiment.ABLATION}
            else ("ineligible", None)
        )
        usage = data.usage if data else None
        recovery = data.recovery if data else None
        rows.append(
            {
                "experiment": item.experiment,
                "slot": item.key,
                "experiment_id": plan.run_id,
                "case_key": item.case.key,
                "project": item.case.project,
                "arm": item.arm,
                "trial": item.trial,
                "status": status,
                "source_run_id": data.source_run_id if data else None,
                "report_run_id": report.run_id if report else None,
                "analysis_cache_hit": report.analysis_cache_hit if report else None,
                "resumed": report.resumed if report else None,
                "steady_model_unverified": bool(
                    item.experiment == Experiment.RUNNERS
                    and item.trial == "steady"
                    and data is not None
                    and report is not None
                    and data.origin == "recorded"
                    and (usage is None or usage.actual_model is None)
                ),
                "origin": data.origin if data else None,
                "runner": data.runner if data else None,
                "adapter_revision": data.adapter_revision if data else None,
                "attempted": bool(
                    report and (report.attempts or report.llm_calls or (data and data.started_at))
                ),
                "attempts": report.attempts if report else None,
                "outcome": outcome,
                "compiled": {
                    ValidateOutcome.ACCEPT: True,
                    ValidateOutcome.STILL_CRASHES: True,
                    ValidateOutcome.COMPILE_FAIL: False,
                }.get(outcome),
                "all_original_povs_passed": (
                    False
                    if outcome == ValidateOutcome.STILL_CRASHES
                    else data.all_original_povs_passed
                    if data
                    else None
                ),
                "baseline_crash_confirmed": data.baseline_crash_confirmed if data else None,
                "additional_validation": data.additional_validation if data else None,
                "plausible": data.plausible if data else None,
                "reference_agreement": (
                    reference_agreement(item, data, plan)
                    if item.experiment == Experiment.SMOKE
                    else None
                ),
                "correct": correct,
                "review_status": review_status,
                "candidate_list_complete": data.candidate_list_complete if data else None,
                "elapsed_seconds": data.elapsed if data else None,
                "setup_seconds": data.setup_seconds if data else None,
                "llm_calls": data.llm_calls if data else None,
                "resume_outcome": recovery.outcome if recovery else None,
                "interruption_stage": recovery.interruption_stage if recovery else None,
                "repeated_work": recovery.repeated_work if recovery else None,
                "failure_category": (
                    data.failure_category
                    if data and data.failure_category
                    else (
                        "missing_evidence"
                        if status == Status.BLOCKED
                        else "timeout"
                        if status == Status.TIMED_OUT
                        else "run_failed"
                        if status == Status.FAILED
                        else None
                    )
                ),
                "paper": item.case.reference,
                "artifacts": data.artifacts if data else (),
                **(
                    usage.model_dump()
                    if usage
                    else {
                        key: None
                        for key in (
                            "actual_model",
                            "input_tokens",
                            "output_tokens",
                            "retries",
                            "estimated_cost_microdollars",
                        )
                    }
                ),
            }
        )
    grouped = {exp: [row for row in rows if row["experiment"] == exp] for exp in Experiment}
    smoke, plausible = grouped[Experiment.SMOKE], grouped[Experiment.PLAUSIBLE]
    summary = {
        "experiment_id": plan.run_id,
        "mode": mode,
        "recorded_evidence_present": any(
            data.origin == "recorded" and data.report for data in observations.values()
        ),
        "smoke": {
            **case_counts(smoke),
            "comparison": dict(Counter(row["reference_agreement"] for row in smoke)),
        },
        "plausible": {
            **case_counts(plausible),
            "projects": by_project(plausible),
            "published_baselines": published_comparisons(plausible, "plausible", correctness=False),
        },
        "correctness": {
            **correctness_counts(
                plausible, [d for row in plausible for d in decisions_by_slot[row["slot"]]]
            ),
            "published_baselines": published_comparisons(plausible, "correct", correctness=True),
        },
        "ablation": ablation_summary(grouped[Experiment.ABLATION]),
        "runners": compare_runners(grouped[Experiment.RUNNERS]),
    }
    return rows, summary
