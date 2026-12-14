# Validation engine + artifacts (Aarya)

`ValidationEngine.validate(scenario, candidate) -> ValidateResult` implements
**only** `LabAdapter.validate`, on the frozen contracts. `rebuild`, `analyze` and
`analyze_for_guide` stay with the lab (Batuhan).
It applies one candidate in the Docker lab, rebuilds, runs the PoV, restores
the source, and saves everything under `runs/<project>/<vul_id>/<run_id>/validation/`.
`Scenario.run_id` is required (PR #6), so separate runs of one bug never mix.

Pass/fail rules are copied from upstream `test.py` / `scenario.py`, so
"plausible" means the same thing as in the paper.

## Contract with the repair engine

| Mode | Candidate fields | Used by |
|---|---|---|
| Function | `patched_function` replaces lines `start_line..end_line` of `metadata["file"]` | Repair engine (Gaurang) |
| Diff | `metadata["diff"]` = unified-diff hunks for `metadata["file"]` (`start_line`/`end_line` ignored) | Replaying the paper's patches |

- Line numbers are **1-based and inclusive**, counted by splitting on `\n` only
  (form feeds `^L` do not start a new line).
- `metadata["file"]`: a path relative to the bug's source directory, a bare file
  name (looked up; must be unique), or an absolute path. After normalising it must
  stay **inside the source directory**; `..` or outside paths are rejected as `compile_fail`.
- `metadata["candidate_id"]`: optional (the repair engine sets one); cleaned to a single
  path segment. Without it the id is a 16-char hash of the candidate.

## Outcomes

| `outcome` | When | Control should |
|---|---|---|
| `accept` | builds and PoV passes | stop: plausible |
| `compile_fail` | can't apply (bad lines/diff) or build fails | keep in failed pool, re-analyze |
| `still_crashes` | builds, PoV fails | keep in failed pool for ranking/refine |
| `timeout` | build > 900 s or PoV > 30 s | discard, no refine |
| `error` | lab problem (Docker down, missing file) | stop, read `message` |

## `ValidateResult.metadata` (for Nam's report and Gaurang's import)

`candidate_id`, `attempt`, `file`, `patch` (artifact ref), `patch_sha256`,
`validation` (artifact ref), `build_log`, `pov_log`, `applied`, `compiled`,
`restored`, `compile_seconds`, `test_seconds`, `tests`,
`baseline_crash_confirmed`, `all_original_povs_passed`,
`validation_policy` = `compile-and-all-original-povs`.

Artifact refs are relative to `runs/`, e.g.
`libtiff/CVE-2016-3186/run-1/validation/attempt_1/<candidate_id>/patch.diff`, the format the
platform import expects. `restored: false` means the source tree is dirty:
restore `/data` from `/data_bak` before the next run.

## Files on disk

Paths come from control's `ArtifactStore.run_dir()`, so project / vul_id / run_id
go through `assert_artifact_id`, and candidate ids are checked the same way.

    runs/<project>/<vul_id>/<run_id>/
        analyze.json, validate_attempt_<N>.json, report.json      (control)
        validation/
            baseline.json                                         unpatched PoV, must crash
            attempt_<N>/<candidate_id>/
                patch.diff  build.log  pov.log  validation.json

Every call to `validate()` writes `validation.json`, including failures before
the patch is applied. Candidates sit under their attempt, so reusing an id in a
later attempt never overwrites the earlier record.

## Commands

    make lint test                                   # no Docker needed

    # sanity check against the paper (needs Batuhan's LoopRepair container)
    python -m looprepair.validation.replay_paper_patch \
        --upstream ../upstream-looprepair libtiff CVE-2016-3186
    python -m looprepair.validation.replay_paper_patch --upstream ../upstream-looprepair --all

    # table for the Evaluation / Preliminary results slides
    python -m looprepair.validation.summarize runs --run-id <run_id> --out results/validation_summary

## Use from the orchestrator / lab adapter

    from looprepair.contracts.models import Scenario
    from looprepair.validation import DockerRunner, ValidationEngine

    engine = ValidationEngine(DockerRunner(), runs_root="runs")
    scenario = Scenario(project="libtiff", vul_id="CVE-2016-3186", run_id="run-1",
                        bug_json=..., work_dir=...)

    lab.rebuild(scenario)                # or: engine.prepare(scenario)
    engine.mark_rebuilt(scenario)        # not needed after engine.prepare()
    result = engine.validate(scenario, candidate)   # runs the baseline on first use

The baseline PoV needs a clean, unpatched build. `validate()` restores the source
but does not rebuild, so after any candidate the binary may still be patched: a
new run must rebuild (and call `mark_rebuilt`/`prepare`) before its first
`validate()`, otherwise it returns `error` instead of a wrong baseline. Each run's
baseline is cached in its own `baseline.json`.

Batuhan's `LabAdapter.validate` can simply return `engine.validate(scenario, candidate)`.
