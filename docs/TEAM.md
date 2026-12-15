# Team responsibilities

Four people. One owner per folder. Others may help; the owner merges and explains that part in the writeup.

## P0 — Control plane

**Folders:** `src/looprepair/control/`, leads `src/looprepair/contracts/`, tests in `tests/control/`

**Owns**
- Stage order: rebuild → analyze → generate → validate → maybe refine → report
- CLI entry commands
- Timeouts, max 3 attempts, LLM call budget
- Checkpoints and resume
- Writing `report.json` (time per stage, LLM calls, plausible, resumed)

**Does not own**
- Docker / KLEE / PoV execution
- Prompts or patch generation

## P1 — Lab / validation

**Folders:** `src/looprepair/lab/`, tests in `tests/lab/`

**Owns**
- Using Docker image `fino2020/looprepair:v1.0`
- Rebuild, analyze (localization / taint), validate (apply patch + PoV)
- Clear outcomes back to control: accept / compile fail / still crashes / timeout
- Smoke CVE setup docs when ready

**Does not own**
- Stage machine / budgets
- LLM prompts

## P2 — Repair / LLM

**Folders:** `src/looprepair/repair/`, `prompts/`, tests in `tests/repair/`

**Owns**
- Extracting the vulnerable function
- Prompt files (copy from upstream; record commit)
- Generate and refine via the model
- Ranking failing patches with signals from lab

**Does not own**
- Global attempt budget (control sets that)
- Running the crash test

## P3 — Platform / eval

**Folders:** `src/looprepair/platform/`, `docs/`, tests in `tests/platform/`

**Owns**
- Reproduce instructions and experiment tables
- CI when the team adds it
- Aggregating `report.json` into RQ metrics
- RQ2 review scheduling (two reviewers + tie-break)

**Does not own**
- Repair algorithm or Docker lab code

## Collaboration rules

1. Freeze shared contracts in `contracts/` before feature work; change them only with all four agreeing.
2. Work on branches named `looprepair/<area>` (e.g. `looprepair/control-plane`, `looprepair/lab`, `looprepair/repair`, `looprepair/platform`).
3. Put tests under the matching `tests/<area>/` folder.
4. Do not commit API keys. Do not vendor VulnLoc+ C sources into this repo.
5. Integrate on one agreed smoke scenario once adapters exist.

## CI and quality bar

- PR CI runs `ruff` + `pytest` only. No Docker, no live LLM, no network beyond PyPI.
- Contracts in `src/looprepair/contracts/` are frozen: change only with agreement across packages that import them.
- Prefer fail-loud errors and typed reports over silent skips.
- After `ci` is green on `master`, require the `ci` check on PRs into `master`.

## Ownership questions for team review

- Confirm who coordinates the DockerLab handoff across CLI registration, validator configuration, and artifact ownership.
- Discuss any proposed changes to function extraction, ranking, or CI responsibilities as a team. The agreements above apply until the team decides otherwise.
- Nam must explicitly review PR #11's changes to `src/looprepair/control/` and `src/looprepair/cli/` before merge.
