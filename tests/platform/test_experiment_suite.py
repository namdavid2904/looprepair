"""Contract, checkpoint, reporting and offline experiment regression tests."""

import csv
import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from pydantic import ValidationError

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    RunReport,
    Scenario,
    StageTiming,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.control.artifacts import ArtifactStore
from looprepair.control.config import Settings
from looprepair.control.orchestrator import Orchestrator
from looprepair.lab.base import LabAdapter
from looprepair.platform.campaign import Campaign
from looprepair.platform.experiment_cli import main, markdown_summary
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
from looprepair.repair.base import RepairAdapter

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


def example(
    plan, work, *, outcome=ValidateOutcome.ACCEPT, elapsed=10.0, cache_hit=False, **changes
) -> Observation:
    data = mock_observation(plan, work).model_dump()
    report = RunReport(
        schema_version="2",
        run_id=changes.get("source_run_id", data["source_run_id"]),
        experiment_id=plan.run_id,
        model_name=plan.conditions.model.model,
        config_fingerprint="fixture-config",
        analysis_cache_hit=cache_hit,
        resumed=False,
        project=work.case.project,
        vul_id=work.case.case_id,
        final_outcome=outcome,
        plausible=outcome == ValidateOutcome.ACCEPT,
        attempts=1,
        llm_calls=2,
        wall_clock_seconds=elapsed,
    )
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
    review_packets = packets(plan.run_id, observations, {})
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
    review_packets = packets(plan.run_id, seen, refs)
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
        decisions(packets(plan.run_id, seen, {}), [a])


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
        same_case = next(item for item in plan.work if item.case == first.case and item != first)
        with pytest.raises(ValueError, match="another slot"):
            campaign.record(same_case, example(plan, same_case, source_run_id=data.source_run_id))
        assert campaign.record(second, example(plan, second, source_run_id=data.source_run_id))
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
    assert not json.loads((root / "summary.json").read_text())["recorded_evidence_present"]
    assert "Empirical results are unavailable" in (root / "summary.md").read_text()
    with (root / "cases.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 90
    assert {row["experiment_id"] for row in rows} == {"mock"}
    assert all(row["source_run_id"] == row["report_run_id"] for row in rows)
    assert "run_id" not in rows[0]
    packets_json = json.loads((root / "review-packets.json").read_text())
    assert all(packet["experiment_id"] == "mock" for packet in packets_json)
    assert all(packet["report_run_id"] == packet["source_run_id"] for packet in packets_json)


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
    assert summary["recorded_evidence_present"]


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


@pytest.mark.parametrize("version", [None, "1", "3"])
def test_wire_report_requires_explicit_v2(plan, version):
    data = example(plan, plan.work[0]).model_dump(mode="json")
    if version is None:
        del data["report"]["schema_version"]
    else:
        data["report"]["schema_version"] = version
    with pytest.raises(ValidationError, match="schema_version"):
        Observation.model_validate_json(json.dumps(data))


def test_import_validates_report_and_plan_identity(plan):
    item = plan.work[0]
    data = example(plan, item).model_dump()
    data["report"]["run_id"] = "other-run"
    with pytest.raises(ValidationError, match="source_run_id"):
        Observation.model_validate(data)
    del data["report"]["run_id"]
    with pytest.raises(ValidationError, match="Field required"):
        Observation.model_validate(data)

    for key, value in (("experiment_id", "other-experiment"), ("model_name", "gpt-4o-mini")):
        data = example(plan, item).model_dump()
        data["report"][key] = value
        with pytest.raises(ValueError, match=key):
            check_observation(plan, item, Observation.model_validate(data), "recorded")

    data = example(plan, item).model_dump()
    data["usage"]["actual_model"] = "gpt-4o-mini"
    with pytest.raises(ValueError, match="actual model"):
        check_observation(plan, item, Observation.model_validate(data), "recorded")


def test_mock_run_id_depends_on_configuration(plan):
    item = plan.work[0]
    first = mock_observation(plan, item)
    assert first.source_run_id == first.report.run_id
    assert first.report.experiment_id == plan.run_id
    assert first.report.model_name == plan.conditions.model.model
    assert first == mock_observation(plan, item)
    changed = plan.conditions.model_copy(update={"case_timeout_seconds": 1})
    assert mock_observation(
        plan.model_copy(update={"conditions": changed}), item
    ).source_run_id != (first.source_run_id)


def test_steady_rejects_cache_hit_or_resume_and_omits_unknown_cache(plan):
    work = [item for item in plan.work if item.experiment == Experiment.RUNNERS]
    team = next(item for item in work if item.runner == "team" and item.trial == "steady")
    upstream = next(item for item in work if item.case == team.case and item.runner == "upstream")
    for field in ("analysis_cache_hit", "resumed"):
        raw = example(plan, team).model_dump()
        raw["report"][field] = True
        with pytest.raises(ValueError, match="fresh run"):
            check_observation(plan, team, Observation.model_validate(raw), "recorded")
    unknown = example(plan, team, cache_hit=None)
    check_observation(plan, team, unknown, "recorded")
    _, summary = report_summary(plan, {team.key: unknown, upstream.key: example(plan, upstream)})
    assert summary["runners"]["steady_cache_unverified"] == 1
    assert summary["runners"]["median_case_seconds"]["n"] == 0


@pytest.mark.parametrize("legacy_report", [True, False])
def test_campaign_migrates_scoped_schema_or_preserves_legacy_payload(
    tmp_path,
    pinned_config,
    legacy_report,
):
    plan = load_plan(pinned_config, "legacy", REVISION)
    item = plan.work[0]
    data = example(plan, item).model_dump(mode="json")
    if legacy_report:
        data["report"]["schema_version"] = "1"
    payload = json.dumps(data)
    path = tmp_path / "legacy.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE campaign (id INTEGER PRIMARY KEY, mode TEXT, plan TEXT)")
        db.execute("INSERT INTO campaign VALUES (1, ?, ?)", (Mode.IMPORT, plan.model_dump_json()))
        db.execute(
            "CREATE TABLE evidence (slot TEXT PRIMARY KEY, "
            "source_run_id TEXT UNIQUE, observation TEXT)"
        )
        db.execute(
            "INSERT INTO evidence VALUES (?, ?, ?)", (item.key, data["source_run_id"], payload)
        )
    if legacy_report:
        with pytest.raises(ValueError, match="database left unchanged"):
            Campaign(path, plan, Mode.IMPORT)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("SELECT * FROM evidence").fetchone() == (
                item.key,
                data["source_run_id"],
                payload,
            )
    else:
        with closing(Campaign(path, plan, Mode.IMPORT)) as campaign:
            report = campaign.observations()[item.key].report
            assert report is not None
            assert report.model_dump(mode="json") == data["report"]
            assert campaign.record(
                plan.work[1],
                example(
                    plan,
                    plan.work[1],
                    source_run_id=data["source_run_id"],
                ),
            )


def test_concurrent_campaign_import_is_idempotent(tmp_path, pinned_config):
    plan = load_plan(pinned_config, "concurrent", REVISION)
    item = plan.work[0]
    data = example(plan, item)
    path = tmp_path / "campaign.sqlite3"

    def record():
        with closing(Campaign(path, plan, Mode.IMPORT)) as campaign:
            return campaign.record(item, data)

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(lambda _: record(), range(2))) == [False, True]


def test_default_output_uses_experiment_directory(tmp_path, monkeypatch):
    config = CONFIG.resolve()
    monkeypatch.chdir(tmp_path)
    assert main(["--config", str(config), "--git-commit", REVISION, "--run-id", "fixture"]) == 0
    assert (tmp_path / "experiments/out/fixture/cases.csv").is_file()
    assert not (tmp_path / "runs").exists()


def test_csv_escapes_formula_like_run_ids_but_json_preserves_them(tmp_path, pinned_config):
    plan = load_plan(pinned_config, "csv-ids", REVISION)
    item = plan.work[0]
    observation = example(plan, item, source_run_id="=1+1")
    evidence = tmp_path / "evidence.json"
    evidence.write_text(observation.model_dump_json(exclude_unset=True))
    assert (
        main(
            [
                "--config",
                str(pinned_config),
                "--mode",
                "import",
                "--run-id",
                plan.run_id,
                "--git-commit",
                REVISION,
                "--evidence",
                str(evidence),
                "--output",
                str(tmp_path),
            ]
        )
        == 0
    )
    root = tmp_path / plan.run_id
    with (root / "cases.csv").open(newline="") as stream:
        row = next(csv.DictReader(stream))
    assert row["report_run_id"] == "'=1+1"
    assert row["source_run_id"] == "'=1+1"
    assert (
        json.loads((root / "observations.json").read_text())[item.key]["report"]["run_id"] == "=1+1"
    )


def _steady_runner_pair(plan):
    steady = [
        item
        for item in plan.work
        if item.experiment == Experiment.RUNNERS and item.trial == "steady"
    ]
    team = next(item for item in steady if item.runner == "team")
    upstream = next(item for item in steady if item.case == team.case and item.runner == "upstream")
    return team, upstream


def test_minimal_artifact_report_does_not_invent_measurements(tmp_path, plan):
    team, upstream = _steady_runner_pair(plan)
    report = RunReport(
        project=team.case.project, vul_id=team.case.case_id, run_id="minimal", attempts=0
    )
    report.timings.append(StageTiming(stage="fixture", seconds=0.5))
    report.errors.append("fixture diagnostic")
    store = ArtifactStore(tmp_path)
    path = store.save_report(report.project, report.vul_id, report.run_id, report)
    saved = json.loads(path.read_text())
    assert saved["schema_version"] == "2"
    assert saved["timings"] == [{"stage": "fixture", "seconds": 0.5}]
    assert saved["errors"] == ["fixture diagnostic"]
    assert "llm_calls" not in saved and "wall_clock_seconds" not in saved

    loaded = store.load_report(report.project, report.vul_id, report.run_id)
    observation = example(
        plan,
        team,
        source_run_id=report.run_id,
        report=loaded,
        outcome=ValidateOutcome.COMPILE_FAIL,
    )
    rows, summary = report_summary(
        plan,
        {
            team.key: observation,
            upstream.key: example(plan, upstream),
        },
    )
    row = next(row for row in rows if row["slot"] == team.key)
    assert row["llm_calls"] is None and row["elapsed_seconds"] is None
    assert summary["runners"]["total_llm_calls"] == {"n": 0, "team": None, "upstream": None}
    assert summary["runners"]["median_case_seconds"] == {"n": 0, "team": None, "upstream": None}


@pytest.mark.parametrize(
    "measurements",
    [
        {},
        {"llm_calls": 0},
        {"wall_clock_seconds": 0.0},
        {"llm_calls": 3, "wall_clock_seconds": 2.5},
    ],
)
def test_artifact_measurements_survive_import_and_sqlite(tmp_path, pinned_config, measurements):
    plan = load_plan(pinned_config, "measurement-roundtrip", REVISION)
    team, upstream = _steady_runner_pair(plan)
    report = RunReport(
        project=team.case.project,
        vul_id=team.case.case_id,
        run_id="measured",
        analysis_cache_hit=False,
        final_outcome=ValidateOutcome.COMPILE_FAIL,
        attempts=1,
    )
    for field, value in measurements.items():
        setattr(report, field, value)
    store = ArtifactStore(tmp_path / "runs")
    path = store.save_report(report.project, report.vul_id, report.run_id, report)
    saved = json.loads(path.read_text())
    assert set(saved["measured_fields"]) == set(measurements)
    for key in ("llm_calls", "wall_clock_seconds"):
        assert (key in saved) == (key in measurements)

    # Even a full dump of a modern report cannot make an omitted measurement explicit.
    loaded = store.load_report(report.project, report.vul_id, report.run_id)
    observation = example(
        plan,
        team,
        source_run_id=report.run_id,
        outcome=ValidateOutcome.COMPILE_FAIL,
        report=loaded.model_dump(mode="json"),
    )
    database = tmp_path / "campaign.sqlite3"
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign:
        assert campaign.record(team, observation)
        assert campaign.record(upstream, example(plan, upstream))
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign:
        seen = campaign.observations()
        assert not campaign.record(team, observation)
    assert seen[team.key].llm_calls == measurements.get("llm_calls")
    assert seen[team.key].elapsed == measurements.get("wall_clock_seconds")
    _, summary = report_summary(plan, seen)
    comparison = summary["runners"]
    assert comparison["comparable_cases"] == [team.case.key]
    for field, key, upstream_value in (
        ("llm_calls", "total_llm_calls", 2),
        ("wall_clock_seconds", "median_case_seconds", 10.0),
    ):
        assert comparison[key] == {
            "n": int(field in measurements),
            "team": measurements.get(field),
            "upstream": upstream_value if field in measurements else None,
        }


def test_legacy_default_filled_reports_stay_unmeasured_on_reload(tmp_path, pinned_config):
    plan = load_plan(pinned_config, "legacy-measurements", REVISION)
    team, upstream = _steady_runner_pair(plan)
    observation = example(plan, team, outcome=ValidateOutcome.COMPILE_FAIL)
    old_evidence = observation.model_dump(mode="json", exclude_unset=True)
    old_evidence["report"].pop("measured_fields")
    old_evidence["report"].update(llm_calls=0, wall_clock_seconds=0.0)
    store = ArtifactStore(tmp_path / "runs")
    report = observation.report
    assert report is not None
    path = store.run_dir(report.project, report.vul_id, report.run_id) / "report.json"
    path.parent.mkdir(parents=True)
    legacy_artifact = report.model_dump(mode="json")
    legacy_artifact.pop("measured_fields")
    legacy_artifact.update(llm_calls=0, wall_clock_seconds=0.0)
    path.write_text(json.dumps(legacy_artifact))
    old_report = store.load_report(report.project, report.vul_id, report.run_id)
    assert not {"llm_calls", "wall_clock_seconds"} & old_report.model_fields_set
    # Saving the loaded report cannot retroactively attest to the legacy defaults.
    store.save_report(report.project, report.vul_id, report.run_id, old_report)
    assert json.loads(path.read_text())["measured_fields"] == []

    database = tmp_path / "campaign.sqlite3"
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign, campaign.db:
        campaign.db.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?)",
            (team.key, report.project, report.vul_id, report.run_id, json.dumps(old_evidence)),
        )
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign:
        seen = campaign.observations()
        assert not campaign.record(team, Observation.model_validate(old_evidence))
    assert seen[team.key].llm_calls is None and seen[team.key].elapsed is None
    seen[upstream.key] = example(plan, upstream)
    _, summary = report_summary(plan, seen)
    assert summary["runners"]["median_case_seconds"] == {"n": 0, "team": None, "upstream": None}
    assert summary["runners"]["total_llm_calls"] == {"n": 0, "team": None, "upstream": None}

    old_evidence["report"].update(llm_calls=3, wall_clock_seconds=1.25)
    positive = Observation.model_validate_json(json.dumps(old_evidence))
    assert positive.llm_calls == 3 and positive.elapsed == 1.25


@pytest.mark.parametrize(
    "prior_format, measurements",
    [
        ("checkpoint-only", {}),
        ("legacy-defaults", {}),
        ("artifact", {}),
        ("artifact", {"llm_calls": 0, "wall_clock_seconds": 0.0}),
        ("artifact", {"llm_calls": 2, "wall_clock_seconds": 1.25}),
    ],
    ids=["checkpoint-only", "legacy-defaults", "unmeasured", "measured-zero", "measured-nonzero"],
)
def test_resume_report_measurements_survive_import(
    tmp_path, pinned_config, prior_format, measurements
):
    plan = load_plan(pinned_config, "resume-measurements", REVISION)
    item = next(item for item in plan.work if item.trial == "recovery" and item.runner == "team")
    scenario = Scenario(
        project=item.case.project,
        vul_id=item.case.case_id,
        run_id="fixture-resume",
        bug_json=tmp_path / "unused.json",
        work_dir=tmp_path / "unused",
    )
    settings = Settings(runs_dir=tmp_path / "runs", max_attempts=1)
    store = ArtifactStore(settings.runs_dir)
    ids = (scenario.project, scenario.vul_id, scenario.run_id)
    validation = ValidateResult(outcome=ValidateOutcome.COMPILE_FAIL)
    store.save_candidate(*ids, Candidate(patched_function="int sum(void) { return 3; }", attempt=1))
    store.save_validate(*ids, 1, validation)
    path = store.run_dir(*ids) / "report.json"
    prior = RunReport(
        project=scenario.project,
        vul_id=scenario.vul_id,
        run_id=scenario.run_id,
        attempts=1,
        final_outcome=validation.outcome,
        **measurements,
    )
    if prior_format == "legacy-defaults":
        path.write_text(prior.model_dump_json(exclude={"measured_fields"}))
    elif prior_format == "artifact":
        store.save_report(*ids, prior)

    lab = create_autospec(LabAdapter, instance=True)
    lab.analyze.return_value = AnalyzeResult(ok=True)
    repair = create_autospec(RepairAdapter, instance=True)
    resumed = Orchestrator(lab, repair, store, settings).run(scenario, resume=True)
    assert resumed.resumed and resumed.final_outcome == validation.outcome
    repair.generate.assert_not_called()
    repair.refine.assert_not_called()
    lab.validate.assert_not_called()
    saved = json.loads(path.read_text())
    assert saved["schema_version"] == "2"
    assert set(saved["measured_fields"]) == set(measurements)
    assert saved.get("llm_calls") == measurements.get("llm_calls")
    elapsed = saved.get("wall_clock_seconds")
    if "wall_clock_seconds" in measurements:
        assert elapsed > measurements["wall_clock_seconds"]
    else:
        assert elapsed is None

    observation = example(
        plan,
        item,
        source_run_id=scenario.run_id,
        outcome=validation.outcome,
        report=store.load_report(*ids),
        recovery={
            "outcome": "resumed",
            "checkpoint": "fixture/report.json",
            "interruption_stage": "validate",
        },
    )
    database = tmp_path / "resumed.sqlite3"
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign:
        assert campaign.record(item, observation)
    with closing(Campaign(database, plan, Mode.IMPORT)) as campaign:
        imported = campaign.observations()[item.key]
    assert imported.llm_calls == measurements.get("llm_calls")
    assert imported.elapsed == elapsed


@pytest.mark.parametrize("usage", [None, {"input_tokens": 10}])
def test_unverified_steady_model_is_retained_and_reported(plan, usage):
    team, upstream = _steady_runner_pair(plan)
    data = example(plan, team, usage=usage)
    check_observation(plan, team, data, "recorded")
    rows, summary = report_summary(plan, {team.key: data, upstream.key: example(plan, upstream)})
    team_row = next(row for row in rows if row["slot"] == team.key)
    assert team_row["steady_model_unverified"] is True
    comparison = summary["runners"]
    assert comparison["steady_model_unverified"] == 1
    assert comparison["case_outcomes"]["team"]["completed"] == 1
    assert comparison["comparison_status"] == "unavailable"
    assert comparison["median_case_seconds"]["n"] == 0
    assert "without actual-model attestation — 1" in markdown_summary(summary)


def test_verified_model_pairs_and_contradictory_model_is_rejected(plan):
    team, upstream = _steady_runner_pair(plan)
    data = example(plan, team, usage={"actual_model": plan.conditions.model.model})
    check_observation(plan, team, data, "recorded")
    _, summary = report_summary(plan, {team.key: data, upstream.key: example(plan, upstream)})
    assert summary["runners"]["steady_model_unverified"] == 0
    assert summary["runners"]["comparable_cases"] == [team.case.key]

    contradictory = example(plan, team, usage={"actual_model": "contradictory-model"})
    with pytest.raises(ValueError, match="actual model differs"):
        check_observation(plan, team, contradictory, "recorded")


def test_mock_steady_pairs_keep_zero_calls_without_model_attestation(plan):
    seen = {item.key: mock_observation(plan, item) for item in plan.work}
    _, summary = report_summary(plan, seen, mode=Mode.MOCK)
    comparison = summary["runners"]
    assert comparison["steady_model_unverified"] == 0
    calls = comparison["total_llm_calls"]
    assert calls["n"] > 0 and calls["team"] == calls["upstream"] == 0


def test_unverified_upstream_variant_does_not_change_verified_pair_cohort(plan):
    team, upstream = _steady_runner_pair(plan)
    other = next(
        item
        for item in plan.work
        if item.experiment == Experiment.RUNNERS
        and item.trial == "steady"
        and item.runner == "upstream"
        and item.case != upstream.case
    )
    unverified = example(
        plan,
        other,
        usage=None,
        runner="upstream-adapted",
        adapter_revision=REVISION,
    )
    check_observation(plan, other, unverified, "recorded")
    _, summary = report_summary(
        plan,
        {
            team.key: example(plan, team),
            upstream.key: example(plan, upstream),
            other.key: unverified,
        },
    )
    comparison = summary["runners"]
    assert comparison["steady_model_unverified"] == 1
    assert comparison["comparable_cases"] == [team.case.key]
    assert comparison["comparison_status"] == "paired_observations"
