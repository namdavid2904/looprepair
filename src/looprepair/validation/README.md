# Validation engine + artifacts (Aarya)

`ValidationEngine.validate(scenario, candidate) -> ValidateResult` is the
`validate` step of the `LabAdapter` protocol, built on the frozen contracts.
It applies one candidate in the Docker lab, rebuilds, runs the PoV, restores
the source, and saves everything under `runs/<project>/<vul_id>/<run_id>/validation/`.
`Scenario.run_id` is required (PR #6), so separate runs of one bug never mix.

Pass/fail rules are copied from upstream `test.py` / `scenario.py`, so
"plausible" means the same thing as in the paper.

## How a candidate is applied

| Mode | Candidate fields | Used by |
|---|---|---|
| Function | `patched_function` replaces lines `start_line..end_line` (1-based, inclusive) of `metadata["file"]` | Repair engine (Gaurang) |
| Diff | `metadata["diff"]` = unified-diff hunks for `metadata["file"]` | Replaying the paper's patches |

`metadata["file"]` can be an absolute path in the container, a path relative
to the bug's source directory, or just a file name (looked up; must be unique).
`metadata["candidate_id"]` is optional (the repair engine sets one); it is cleaned to a single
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

    from looprepair.validation import DockerRunner, ValidationEngine
    engine = ValidationEngine(DockerRunner(), runs_root="runs")
    # after lab.rebuild(scenario):
    engine.baseline(scenario)            # optional; validate() calls it on first use
    result = engine.validate(scenario, candidate)

Batuhan's `LabAdapter.validate` can simply return `engine.validate(scenario, candidate)`.
