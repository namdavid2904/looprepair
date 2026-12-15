# Team responsibilities

Four people share the project. Each folder has one owner who merges that area and explains it in the writeup. Others may help. Location prediction is Nam’s feature end to end, not a shared repair task.

## P0. Control plane and location prediction (Nam Pham)

**Folders:** `src/looprepair/control/`, `src/looprepair/cli/`, leads `src/looprepair/contracts/`, location prediction under `src/looprepair/repair/location_predict.py` and the two-call path in `RepairEngine`, tests in `tests/control/`, `tests/cli/`, and the location-prediction repair tests.

**Owns**

- Stage order: rebuild, analyze, generate or refine, validate, then report
- CLI commands `repair`, `batch`, and `smoke-status`, plus the adapter registry
- Settings, `config_fingerprint`, analyze cache keys, and attempt resume
- Run folder checkpoints, including `location_predict_attempt_N` and clearing them on `--no-resume`
- Feature flags `location_prediction` and `trace_ranking` on Settings and the CLI
- Writing `report.json` with identity, timings, attempt-level LLM rows, plausible, resumed, and errors
- Location prediction end to end: consuming `vulnerable_locations` (or offline hunk overrides), LLM #1 sequence prediction, predict checkpoints, and LLM #2 patch generation when the flag is on

**Does not own**

- Docker image lifecycle, KLEE execution, or PoV replay inside the container
- OpenAI transport and dollar ledger mechanics (Gaurang)
- Base prompt files for ordinary generate without location prediction

## P1. Lab (Batuhan)

**Folders:** `src/looprepair/lab/`, tests in `tests/lab/`

**Owns**

- The `fino2020/looprepair:v1.0` container workflow and container-side scripts
- Rebuild, analyze (including emitting localization-derived metadata the control plane consumes), and guide analysis
- Lab-side ranking wrappers over shared ranking helpers
- Lab setup and smoke documentation

**Does not own**

- The orchestrator stage machine or attempt budgets
- Model prompts or OpenAI calls

## P1. Validation (Aarya)

**Folders:** `src/looprepair/validation/`, tests in `tests/validation/`

**Owns**

- Applying a candidate, rebuilding with ASan, confirming the baseline still crashes, replaying PoVs, and restoring sources
- Contamination guards and validation artifacts under the run folder
- Outcomes returned to control: accept, compile fail, still crashes, timeout, or error

**Does not own**

- Orchestrator stop and refine policy
- Docker analyze or KLEE

## P2. Repair base path (Gaurang)

**Folders:** `src/looprepair/repair/` (except the location-prediction path Nam owns), `prompts/`, tests in `tests/repair/` for the shared engine and provider

**Owns**

- Caller-approved generate and refine when location prediction is off
- Prompt files copied from upstream, with the upstream commit recorded
- Refine-time trace ranking helpers and their use against `guide_baseline`
- OpenAI provider integration and the campaign dollar ledger

**Does not own**

- When guide runs or how many attempts are allowed (control)
- Location prediction’s two-call path and predict checkpoints (Nam)
- PoV execution (validation)

## P3. Platform and evaluation (Gaurang with the team)

**Folders:** `src/looprepair/platform/`, campaign-oriented docs, tests in `tests/platform/`

**Owns**

- Experiment suite: cohorts, evidence import, SQLite campaigns, review packets, and RQ metric tables
- Reproduce instructions for report tables in `docs/reproduce.md`
- Scheduling RQ2 review (two independent reviewers and a tie-break)

**Does not own**

- Docker lab runtime or the control-plane FSM

## Collaboration rules

1. Freeze shared contracts in `contracts/` before feature work. Change them only when all four agree.
2. Use branch names like `looprepair/control-plane`, `looprepair/lab`, `looprepair/repair`, or `looprepair/platform`.
3. Put tests under the matching `tests/<area>/` folder.
4. Never commit API keys. Never vendor VulnLoc+ C sources into this repository.
5. Keep feature flags off by default so without-both smoke stays safe. Turn location prediction or ranking on only for the ablation arms that need them.

## CI and quality bar

Pull request CI runs `ruff` and `pytest` only. It does not start Docker, call a live model, or use the network beyond PyPI. Prefer fail-loud typed errors over silent skips. Require a green `ci` check before merging to `master`.

## Ownership notes

The CLI registers DockerLab, but Batuhan owns container behavior and Aarya owns PoV evidence under the run folder. Ranking helpers live under repair with a lab compatibility wrapper. Gaurang owns refine-time ranking. Nam owns location prediction, including predict checkpoints and fingerprinting the flag so resume cannot mix configs.
