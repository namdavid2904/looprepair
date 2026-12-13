"""Contract, checkpoint, reporting and offline experiment regression tests."""

import csv
import json
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from pydantic import ValidationError

from looprepair.contracts.models import RunReport, ValidateOutcome
from looprepair.platform.campaign import Campaign
from looprepair.platform.experiment_cli import main
from looprepair.platform.experiment_metrics import summarize
from looprepair.platform.experiments import (
    VARIANTS,
    Experiment,
    Mode,
    PaperOutcome,
    Plan,
    load_manifest,
    load_plan,
)
from looprepair.platform.observations import (
    Observation,
    check_observation,
    mock_observation,
)
from looprepair.platform.reviews import (
    FixReference,
    Verdict,
    decisions,
    packets,
    review_summary,
)

REVISION = "a" * 40
CONFIG = Path("experiments/phase1.toml")
PINNED_IMAGE = "fino2020/looprepair@sha256:" + "b" * 64


@pytest.fixture
def plan() -> Plan:
    return load_plan(CONFIG, "test-run", REVISION)


@pytest.fixture
def pinned_config(tmp_path: Path) -> Path:
    config = tmp_path / "phase1.toml"
    config.write_text(
        CONFIG.read_text().replace("fino2020/looprepair:v1.0", PINNED_IMAGE),
        encoding="utf-8",
    )
    manifest = CONFIG.parent / "vulnloc-plus-table2.csv"
    (tmp_path / manifest.name).write_bytes(manifest.read_bytes())
    return config


def example(plan, work, *, outcome=ValidateOutcome.ACCEPT, elapsed=10.0, **changes) -> Observation:
    report = RunReport(
        project=work.case.project,
        vul_id=work.case.case_id,
        final_outcome=outcome,
        plausible=outcome == ValidateOutcome.ACCEPT,
        attempts=1,
        llm_calls=2,
        wall_clock_seconds=elapsed,
    )
    data = mock_observation(plan, work).model_dump()
    data.update(
        report=report,
        origin="recorded",
        artifacts=("evidence/validation.json",),
        candidate_list_complete=False,
        candidates=(),
        baseline_crash_confirmed=True,
        all_original_povs_passed=report.plausible,
        usage={"actual_model": plan.conditions.model.model},
    )
    data.update(changes)
    return Observation.model_validate(data)


def report_summary(plan, observations, mode=Mode.IMPORT):
    review_packets = packets(observations, {})
    return summarize(plan, mode, observations, review_packets, decisions(review_packets, []))


def test_manifest_and_cohorts(plan, tmp_path):
    path = CONFIG.parent / "vulnloc-plus-table2.csv"
    cases = load_manifest(path)
    assert len(cases) == 40
    assert len({case.project for case in cases}) == 10
    assert sum(case.reference["looprepair_3"] == PaperOutcome.CORRECT for case in cases) == 15
    assert (
        sum(case.reference["looprepair_3"] != PaperOutcome.NO_PLAUSIBLE_PATCH for case in cases)
        == 27
    )
    selected = [item.case.key for item in plan.work if item.experiment == Experiment.PLAUSIBLE]
    assert len(selected) == len(set(selected)) == 15
    config = tmp_path / CONFIG.name
    config.write_bytes(CONFIG.read_bytes())
    header, *rows = path.read_text().splitlines()
    (tmp_path / path.name).write_text("\n".join([header, *reversed(rows)]), encoding="utf-8")
    assert load_plan(config, "test-run", REVISION) == plan
    config.write_text(CONFIG.read_text().replace("plausible_size = 15", 'plausible_size = "all"'))
    full = load_plan(config, "test-run", REVISION)
    assert len([item for item in full.work if item.experiment == Experiment.PLAUSIBLE]) == 40


def test_manifest_rejects_invalid_rows(tmp_path):
    path = tmp_path / "cases.csv"
    path.write_text("project,case_id,looprepair_3\na,cve-1,\nb,CVE-1,correct\n")
    with pytest.raises(ValueError, match="unique"):
        load_manifest(path)
    path.write_text("project,case_id,looprepair_3\na,cve-1\n")
    with pytest.raises(ValueError, match="line 2"):
        load_manifest(path)
    path.write_text("project,case_id,looprepair_3\na,cve-1,\n")
    assert load_manifest(path)[0].reference["looprepair_3"] is None


@pytest.mark.parametrize(
    "original,replacement",
    [
        ("plausible_size = 15", "plausible_size = 14"),
        ("plausible_size = 15", "plausible_size = 100"),
        ('"libtiff/CVE-2016-5314"', '"libtiff/CVE-1900-0000"'),
        ('"libtiff/CVE-2016-5314"', '"libtiff/CVE-2016-3186"'),
        ("max_iterations = 3", "max_iterations = 0"),
        ("max_retries = 1", "max_retries = 4"),
    ],
)
def test_invalid_config(tmp_path, original, replacement):
    config = tmp_path / CONFIG.name
    config.write_text(CONFIG.read_text().replace(original, replacement))
    (tmp_path / "vulnloc-plus-table2.csv").write_bytes(
        (CONFIG.parent / "vulnloc-plus-table2.csv").read_bytes()
    )
    with pytest.raises(ValueError):
        load_plan(config, "test-run", REVISION)


def test_all_ablation_arms_use_same_cases_and_effective_features(plan):
    cases = [work.case.key for work in plan.work if work.experiment == Experiment.PLAUSIBLE]
    for arm, flags in VARIANTS.items():
        items = [
            work for work in plan.work if work.experiment == Experiment.ABLATION and work.arm == arm
        ]
        assert [work.case.key for work in items] == cases
        fixture = mock_observation(plan, items[0])
        assert fixture.effective_features == flags
        assert ("fixture/location.json" in fixture.artifacts) is flags.location_prediction
        assert ("fixture/ranking.json" in fixture.artifacts) is flags.trace_ranking
        bad_flags = flags.model_copy(update={"trace_ranking": not flags.trace_ranking})
        with pytest.raises(ValueError, match="effective ablation"):
            check_observation(
                plan,
                items[0],
                fixture.model_copy(update={"effective_features": bad_flags}),
                "mock",
            )


def test_observation_uses_existing_contract_and_strips_diagnostics(plan):
    item = plan.work[0]
    raw = example(plan, item).model_dump()
    raw["report"]["metadata"] = {"OPENAI_API_KEY": "secret-marker"}
    raw["report"]["errors"] = ["secret-marker"]
    raw["report"].pop("llm_calls")
    raw["report"].pop("wall_clock_seconds")
    restored = Observation.model_validate(raw)
    serialized = restored.model_dump_json(exclude_unset=True)
    assert "secret-marker" not in serialized and "OPENAI_API_KEY" not in serialized
    assert isinstance(restored.report, RunReport)
    assert restored.llm_calls is None and restored.elapsed is None
    assert restored.plausible is True
    with pytest.raises(ValidationError, match="failing baseline"):
        Observation.model_validate({**raw, "baseline_crash_confirmed": False})
    with pytest.raises(ValidationError, match=r"artifacts\.0"):
        Observation.model_validate({**raw, "artifacts": ["evidence/../.env"]})
    with pytest.raises(ValidationError, match="plausibility"):
        Observation.model_validate({**raw, "report": {**raw["report"], "plausible": False}})


def test_failure_coverage_reference_and_project_counts(plan):
    smoke = plan.work[:3]
    cohort = [work for work in plan.work if work.experiment == Experiment.PLAUSIBLE]
    seen = {
        smoke[0].key: example(plan, smoke[0]),
        smoke[1].key: example(plan, smoke[1], outcome=ValidateOutcome.COMPILE_FAIL),
        smoke[2].key: example(plan, smoke[2], outcome=ValidateOutcome.TIMEOUT),
        cohort[0].key: example(plan, cohort[0]),
        cohort[1].key: example(
            plan,
            cohort[1],
            outcome=ValidateOutcome.STILL_CRASHES,
            baseline_crash_confirmed=False,
        ),
        cohort[2].key: example(
            plan,
            cohort[2],
            report=None,
            disposition="skipped",
            failure_category="excluded",
        ),
    }
    rows, summary = report_summary(plan, seen)
    assert summary["smoke"]["comparison"] == {"agreement": 1, "disagreement": 1, "unavailable": 1}
    assert summary["smoke"]["timed_out"] == 1
    assert summary["plausible"]["attempted"] == 2
    assert summary["plausible"]["completed"] == 1
    assert summary["plausible"]["plausible"] == 1
    assert summary["plausible"]["blocked"] == 12
    assert summary["plausible"]["skipped"] == summary["plausible"]["failed"] == 1
    assert summary["plausible"]["projects"][cohort[0].case.project]["plausible"] == 1
    assert summary["plausible"]["published_baselines"]["looprepair_3"]["n"] == 1
    assert summary["correctness"]["unlisted_candidate_cases"] == 1
    assert rows[2]["plausible"] is None


def test_review_workflow_and_unique_vulnerability_count(plan):
    work, data = next(
        (work, data)
        for work in plan.work
        if work.experiment == Experiment.PLAUSIBLE
        and (data := mock_observation(plan, work)).plausible
    )
    candidate = data.candidates[0]
    data = data.model_copy(
        update={
            "candidates": (
                candidate,
                candidate.model_copy(update={"candidate_id": "second-candidate"}),
            )
        }
    )
    refs = {
        work.case.key: FixReference(repository="https://example.com/project", revision=REVISION)
    }
    seen = {work.key: data}
    review_packets = packets(seen, refs)
    first, second = review_packets

    def review(review_id, person, value, role="independent"):
        return Verdict(
            review_id=review_id,
            reviewer=person,
            role=role,
            verdict=value,
            reasoning="Synthetic verdict for testing.",
            evidence="fixture.txt",
        )

    a, b = review(first, "test-a", "correct"), review(first, "test-b", "incorrect")
    tie = review(first, "test-c", "correct", "adjudicator")
    assert decisions(review_packets, [a])[first].status == "pending"
    assert decisions(review_packets, [a, b])[first].status == "disputed"
    with pytest.raises(ValueError, match="conflicting"):
        decisions(review_packets, [a, tie])
    with pytest.raises(ValueError, match="distinct"):
        decisions(review_packets, [a, b, tie.model_copy(update={"reviewer": "TEST-A"})])
    final = decisions(
        review_packets,
        [
            a,
            b,
            tie,
            review(second, "test-a", "correct"),
            review(second, "test-b", "correct"),
        ],
    )
    scores = review_summary(list(final.values()))
    assert (scores["correct_candidates"], scores["disagreements"], scores["adjudicated"]) == (
        2,
        1,
        1,
    )
    assert scores["agreement_fraction"] == 0.5
    _, summary = summarize(plan, Mode.MOCK, seen, review_packets, final)
    assert summary["correctness"]["correct_cases"] == summary["plausible"]["plausible"] == 1
    assert summary["correctness"]["adjudicated_cases"] == 1
    with pytest.raises(ValueError, match="unavailable"):
        decisions(packets(seen, {}), [a])


def test_runner_metrics_have_matched_denominators_and_elapsed_scope(plan):
    work = [item for item in plan.work if item.experiment == Experiment.RUNNERS]
    first, second, third = [
        item.case.key for item in work if item.runner == "team" and item.trial == "steady"
    ]
    seen = {}
    for item in work:
        if item.trial == "recovery":
            seen[item.key] = mock_observation(plan, item)
        elif item.case.key == first:
            seen[item.key] = example(plan, item, elapsed=4.0 if item.runner == "team" else 5.0)
        elif item.case.key == second:
            outcome = ValidateOutcome.ACCEPT if item.runner == "team" else ValidateOutcome.TIMEOUT
            seen[item.key] = example(plan, item, outcome=outcome, elapsed=99.0)
        elif item.case.key == third:
            seen[item.key] = example(plan, item, timing_scope=None)
    _, summary = report_summary(plan, seen)
    comp = summary["runners"]
    assert comp["comparable_cases"] == sorted([first, third])
    assert comp["median_case_seconds"] == {"n": 1, "team": 4.0, "upstream": 5.0}
    assert comp["total_llm_calls"] == {"n": 2, "team": 4, "upstream": 4}
    assert comp["total_input_tokens"]["upstream"] is None
    assert comp["case_outcomes"]["upstream"]["timed_out"] == 1
    assert comp["recovery"]["upstream"]["outcomes"]["unsupported"] == 3
    adapted = next(item for item in work if item.case.key == first and item.runner == "upstream")
    seen[adapted.key] = example(plan, adapted, runner="upstream-adapted", adapter_revision=REVISION)
    _, summary = report_summary(plan, seen)
    assert summary["runners"]["comparison_status"] == "mixed_upstream_versions"
    assert summary["runners"]["median_case_seconds"]["team"] is None


def test_ablation_correctness_changes_require_full_review_coverage(plan):
    items = [item for item in plan.work if item.experiment == Experiment.ABLATION]
    unsuccessful = {
        item.key: example(plan, item, outcome=ValidateOutcome.COMPILE_FAIL) for item in items
    }
    _, summary = report_summary(plan, unsuccessful)
    assert all(row["correct_case_change_vs_full"] == 0 for row in summary["ablation"].values())
    item = next(item for item in items if item.arm == "without-location")
    unsuccessful[item.key] = example(plan, item)
    _, summary = report_summary(plan, unsuccessful)
    comparison = summary["ablation"][item.arm]
    assert comparison["paired_plausibility"] == {"n": 15, "arm": 1, "full": 0}
    assert comparison["correct_case_change_vs_full"] is None


def test_campaign_records_resume_and_reject_conflicts(plan, tmp_path, pinned_config):
    plan = load_plan(pinned_config, plan.run_id, REVISION)
    path = tmp_path / "checkpoint.sqlite3"
    first, second = plan.work[:2]
    data = example(plan, first)
    with closing(Campaign(path, plan, Mode.IMPORT)) as campaign:
        assert campaign.record(first, data)
    with closing(Campaign(path, plan, Mode.IMPORT)) as campaign:
        assert campaign.observations() == {first.key: data}
        assert not campaign.record(first, data)
        with pytest.raises(ValueError, match="conflicting"):
            campaign.record(first, example(plan, first, elapsed=30))
        with pytest.raises(ValueError, match="another slot"):
            campaign.record(second, example(plan, second, source_run_id=data.source_run_id))
        with pytest.raises(ValueError, match="origin"):
            campaign.record(second, mock_observation(plan, second))
        with pytest.raises(ValueError, match="conditions"):
            campaign.record(second, example(plan, second, git_commit="c" * 40))
    with pytest.raises(ValueError, match="another mode"):
        Campaign(path, plan, Mode.MOCK)


def test_cli_dispatch_checkpoints_and_exports(tmp_path):
    arguments = ["--git-commit", REVISION, "--output", str(tmp_path)]
    assert main([*arguments, "--run-id", "preview"]) == 0
    root = tmp_path / "preview"
    summary = json.loads((root / "summary.json").read_text())
    assert summary["plausible"]["completed"] == 0 and summary["plausible"]["plausible"] is None
    assert len(json.loads((root / "plan.json").read_text())["work"]) == 90
    root = tmp_path / "mock"
    arguments.extend(["--run-id", "mock", "--mode", "mock"])
    assert main([*arguments, "--experiment", "smoke", "--limit", "1"]) == 0
    original = json.loads((root / "observations.json").read_text())
    assert len(original) == 1
    assert main(arguments) == 0
    assert main(arguments) == 0
    observations = json.loads((root / "observations.json").read_text())
    assert len(observations) == 90
    assert all(observations[key] == value for key, value in original.items())
    assert {value["origin"] for value in observations.values()} == {"mock"}
    assert not json.loads((root / "summary.json").read_text())["empirical_evidence_present"]
    assert "Empirical results are unavailable" in (root / "summary.md").read_text()
    with (root / "cases.csv").open(newline="") as stream:
        assert len(list(csv.DictReader(stream))) == 90


def test_import_survives_bad_evidence_and_resumes(tmp_path, pinned_config, capsys):
    plan = load_plan(pinned_config, "imported", REVISION)
    one, two = plan.work[:2]
    files = (tmp_path / "bad.json", tmp_path / "one.json", tmp_path / "two.json")
    files[0].write_text('{"bad_API_KEY": "secret-marker"}')
    for item, path in zip((one, two), files[1:], strict=True):
        path.write_text(example(plan, item).model_dump_json(exclude_unset=True))
    args = [
        "--config",
        str(pinned_config),
        "--mode",
        "import",
        "--run-id",
        plan.run_id,
        "--git-commit",
        REVISION,
        "--output",
        str(tmp_path),
        "--experiment",
        "smoke",
        "--evidence",
        str(files[0]),
        "--evidence",
        str(files[1]),
        "--evidence",
        str(files[2]),
    ]
    assert main([*args, "--limit", "1"]) == 2
    assert "secret-marker" not in capsys.readouterr().err
    assert main([*args, "--limit", "1"]) == 2
    summary = json.loads((tmp_path / plan.run_id / "summary.json").read_text())
    assert summary["smoke"]["completed"] == 2 and summary["smoke"]["blocked"] == 1
    assert summary["empirical_evidence_present"]


def test_process_interruption_recovers_a_committed_checkpoint(tmp_path):
    root = tmp_path / "interrupted"
    root.mkdir()
    source = """
import os
import sys
from pathlib import Path
from looprepair.platform.campaign import Campaign
from looprepair.platform.experiments import Mode, load_plan
from looprepair.platform.observations import mock_observation

plan = load_plan(Path(sys.argv[1]), "interrupted", sys.argv[2])
campaign = Campaign(Path(sys.argv[3]), plan, Mode.MOCK)
item = plan.work[0]
campaign.record(item, mock_observation(plan, item))
os._exit(77)
"""
    exited = subprocess.run(
        [
            sys.executable,
            "-c",
            source,
            str(CONFIG),
            REVISION,
            str(root / "campaign.sqlite3"),
        ],
        check=False,
    )
    assert exited.returncode == 77
    assert not (root / "summary.json").exists()
    assert (
        main(
            [
                "--run-id",
                "interrupted",
                "--mode",
                "mock",
                "--experiment",
                "smoke",
                "--limit",
                "1",
                "--git-commit",
                REVISION,
                "--output",
                str(tmp_path),
            ]
        )
        == 0
    )
    saved = json.loads((root / "observations.json").read_text())
    assert len(saved) == 2
    assert any("CVE-2016-3186" in key for key in saved)


def test_env_is_excluded():
    assert subprocess.run(["git", "check-ignore", ".env"], check=False).returncode == 0
    assert subprocess.check_output(["git", "ls-files", "--", ".env"], text=True) == ""
