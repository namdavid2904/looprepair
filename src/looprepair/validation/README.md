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
| `error` | invalid baseline, contaminated source, lab problem (Docker down, PoV could not start, missing file), or a failed restore | stop, read `message`; never counts as evidence |

## Evidence rules

- **Baseline.** The unpatched PoV runs once per run. Its `status` is `crash`,
  `no_crash`, `timeout` or `error`; only `crash` confirms the vulnerability. Any
  other status makes every candidate in that run `error`, so an invalid baseline
  can never produce `accept`. Timeouts and lab errors are not cached; the next
  call retries.
- **Config provenance.** `baseline.json` stores a fingerprint of bug.json, the
  crash command, build/test env, timeouts, policy and the engine's
  `config_fingerprint` (pass `RunReport.config_fingerprint`). A cached baseline is
  reused only when it matches, so different configs or ablation arms never share one.
- **Restore failure.** The candidate's result becomes `error`
  (`outcome_before_restore_failure` keeps what it would have been), a
  `contaminated.json` marker is written, and every later candidate for that bug
  returns `error` without touching the source, also after a restart. After
  restoring `/data` from `/data_bak`, call `clear_contamination()` and rebuild.
- **PoV that cannot start** (exit 125/126/127, no exit code) is `error`, not
  `still_crashes`.

## `ValidateResult.metadata` (for Nam's report and Gaurang's import)

`candidate_id`, `attempt`, `file`, `patch` (artifact ref), `patch_sha256`,
`validation` (artifact ref), `build_log`, `pov_log`, `applied`, `compiled`,
`restored`, `compile_seconds`, `test_seconds`, `tests`,
`baseline_status`, `baseline_crash_confirmed`, `validation_fingerprint`,
`all_original_povs_passed`, `outcome_before_restore_failure` (only after a failed restore),
`validation_policy` = `compile-and-all-original-povs`.

Artifact refs are relative to `runs/`, e.g.
`libtiff/CVE-2016-3186/run-1/validation/attempt_1/<candidate_id>/patch.diff`, the format the
platform import expects.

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

    # validation sanity table (final experiment metrics come from PR #3)
    python -m looprepair.validation.summarize runs --run-id <run_id> --out results/validation_summary

`summarize` uses the 40 cases evaluated in Table 2 (`data/table2_looprepair.csv`,
from PR #3's case manifest) and leaves out of totals and McNemar every row with an
invalid baseline, a contaminated tree, lab errors without a plausible patch, or a
case outside Table 2. Each excluded row says why.

## Use from the orchestrator / lab adapter

    from looprepair.contracts.models import Scenario
    from looprepair.validation import DockerRunner, ValidationEngine

    scenario = Scenario(project="libtiff", vul_id="CVE-2016-3186", run_id="run-1",
                        bug_json=..., work_dir=...)

    engine = ValidationEngine(DockerRunner(), runs_root="runs",
                              config_fingerprint=report.config_fingerprint)
    lab.rebuild(scenario)                # or: engine.prepare(scenario)
    engine.mark_rebuilt(scenario)        # not needed after engine.prepare()
    result = engine.validate(scenario, candidate)   # runs the baseline on first use

The baseline PoV needs a clean, unpatched build. `validate()` restores the source
but does not rebuild, so after any candidate the binary may still be patched: a
new run must rebuild (and call `mark_rebuilt`/`prepare`) before its first
`validate()`, otherwise it returns `error` instead of a wrong baseline. Each run's
baseline is cached in its own `baseline.json`.

`prepare()` matches upstream `rebuild(clean=True, prebuild=False)`: clean (failure
ignored) then build. The `prebuild` (configure) command runs only with
`prepare(prebuild=True)`, as upstream runs it at setup, not before validation.
`needs_full_rebuild()` is true when bug.json sets `sanitizerflags` or
`rebuild-for-validation`, the two cases where upstream rebuilds before validating.

Batuhan's `LabAdapter.validate` can simply return `engine.validate(scenario, candidate)`.
