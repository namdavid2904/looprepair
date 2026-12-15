# Team responsibilities

Four people. One owner per folder. Others may help; the owner merges and explains that part in the writeup.

## P0 — Control plane (Nam Pham)

**Folders:** `src/looprepair/control/`, `src/looprepair/cli/`, leads `src/looprepair/contracts/`, tests in `tests/control/` and `tests/cli/`

**Owns**
- Stage order: rebuild → analyze → generate → validate → maybe refine → report
- CLI (`looprepair repair`, `batch`, `smoke-status`) and adapter registry wiring
- Settings, `config_fingerprint`, analyze cache key, attempt resume
- Checkpoints under the run folder, including `location_predict_attempt_N` clear-on-`--no-resume`
- Feature flags on Settings/CLI (`location_prediction`, `trace_ranking`) so ablation arms do not silently cross-resume
- Writing `report.json` (identity, timings, LLM attempt rows, plausible, resumed, errors)
- Binding predict checkpoints into `RepairEngine` for the run (repair still owns the two LLM calls)

**Does not own**
- Docker / KLEE / PoV execution
- Prompt text or how the model predicts/patches (repair)
- Parsing `localization.json` into hunks (lab)

## P1 — Lab (Batuhan)

**Folders:** `src/looprepair/lab/`, tests in `tests/lab/`

**Owns**
- Docker image `fino2020/looprepair:v1.0` and container scripts
- Rebuild, analyze (localization / taint), `vulnerable_locations` emit, guide analysis
- Lab ranking compatibility wrappers over shared ranking helpers
- Smoke / setup docs for the container

**Does not own**
- Stage machine / budgets
- LLM prompts

## P1 — Validation (Aarya)

**Folders:** `src/looprepair/validation/`, tests in `tests/validation/`

**Owns**
- Apply candidate, ASan rebuild, baseline crash check, PoV replay, source restore
- Contamination guards and validation artifacts under the run folder
- Clear outcomes back to control: accept / compile fail / still crashes / timeout / error

**Does not own**
- Orchestrator policy or Docker analyze

## P2 — Repair / LLM (Gaurang)

**Folders:** `src/looprepair/repair/`, `prompts/`, tests in `tests/repair/`

**Owns**
- Approved-function generate/refine, location prediction (LLM #1) and patch generation (LLM #2)
- Prompt files (record upstream commit when copying)
- Refine-time trace ranking against `guide_baseline`
- OpenAI provider and dollar ledger integration

**Does not own**
- Global attempt budget and when to call guide (control)
- Running the crash test (validation)

## P3 — Platform / eval (Gaurang with team)

**Folders:** `src/looprepair/platform/`, campaign docs under `docs/`, tests in `tests/platform/`

**Owns**
- Experiment suite: cohorts, import, SQLite campaigns, review packets, RQ metrics
- Reproduce instructions for report tables (`docs/reproduce.md`)
- RQ2 review scheduling (two reviewers + tie-break)

**Does not own**
- Repair algorithm or Docker lab runtime code

## Collaboration rules

1. Freeze shared contracts in `contracts/` before feature work; change them only with all four agreeing.
2. Work on branches named `looprepair/<area>` (e.g. `looprepair/control-plane`, `looprepair/lab`, `looprepair/repair`, `looprepair/platform`).
3. Put tests under the matching `tests/<area>/` folder.
4. Do not commit API keys. Do not vendor VulnLoc+ C sources into this repo.
5. Default feature flags stay off so without-both smoke stays the safe path; turn location/ranking on explicitly for ablation arms.

## CI and quality bar

- PR CI runs `ruff` + `pytest` only. No Docker, no live LLM, no network beyond PyPI.
- Contracts in `src/looprepair/contracts/` are frozen: change only with agreement across packages that import them.
- Prefer fail-loud errors and typed reports over silent skips.
- Require green `ci` on PRs into `master`.

## Ownership notes

- DockerLab CLI registration ships with the control-plane CLI; lab owns container behavior; validation owns PoV evidence under the run folder.
- Ranking helpers live in `repair.ranking` with a lab compatibility wrapper; repair owns refine-time use of ranked guide signals.
- Location prediction: lab supplies hunks, repair runs the two LLM calls, control checkpoints the predict artifact and fingerprints the flag.
