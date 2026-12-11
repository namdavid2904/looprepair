# P0 plan — Control plane (Nam)

**Branch:** `looprepair/control-plane`  
**Owns:** `src/looprepair/control/`, leads `src/looprepair/contracts/`, tests in `tests/control/`  
**Does not own:** Docker/KLEE (`lab/`), prompts/LLM (`repair/`)

---

## Goal

Own the runner that walks one CVE through stages, enforces budgets, resumes after failure, and writes `report.json`. Call lab and repair only through frozen interfaces.

## Stage machine (your core)

```
load → prepare → rebuild → analyze → generate → validate
                                      ↑            |
                                      └─ refine ←──┘ (if failing, attempts < 3)
                                      → report
```

On each step: time it, checkpoint artifacts, decide next state.

## Deliverables (ordered)

### 1. Contracts (week 1 — with whole team)
Freeze in `contracts/` (change only with team agreement):

- `Scenario` — project, vul_id, bug.json path, work_dir  
- `Candidate` — patched function, lines, attempt, metadata  
- `AnalyzeResult` — ok / skip reason, paths to localization + taint, bug_type  
- `ValidateResult` — accept | compile_fail | still_crashes | timeout | error  
- `RunReport` — timings, llm_calls, attempts, plausible, resumed, skip  

### 2. Artifact store + resume
Per CVE under `runs/<project>/<vul_id>/`:

- `analyze.json`, `candidate_attempt_N.json`, `validate_attempt_N.json`, `report.json`  
- Resume = skip stages that already have valid checkpoints  
- Never silent `except: pass` — write errors into the report  

### 3. CLI
- `looprepair repair <project> <vul_id> --bug-json PATH [--resume/--no-resume]`  
- `looprepair smoke-status` (imports + config load)  
- Later: `batch` over a CVE list  

### 4. Orchestrator policy (paper-aligned)
- Max **3** attempts  
- Discard **timeout** candidates (no refine)  
- Keep **compile_fail** and **still_crashes** in the pool  
- Call lab `analyze_for_guide` only when you need ranking signals  
- Ask repair for **top-ranked** refine only (ranking lives in P2; you decide *whether* to iterate)  
- Stop on **accept** or attempt cap  

### 5. RQ4 metrics (your extension story)
`report.json` must support:

- median wall-clock per CVE  
- LLM call count  
- resume success after interrupt  
- plausible yes/no (quality guardrail — do not “speed up” by fixing fewer bugs)  

Performance levers you implement in the runner (not in KLEE):

- checkpoint / resume  
- analysis cache key (project + vul_id + source hash) — lab still runs analysis; you skip re-calling when cache hit  
- early stop on timeout/error without burning remaining attempts  
- private `work_dir` per CVE (so batch can parallelize later)  

### 6. Tests you own
- Contract round-trips  
- Checkpoint save/load + resume skips analyze when present  
- Attempt loop: accept on attempt 1; timeout does not refine; max 3 stops  
- Use fake lab/repair adapters in unit tests (no Docker required)  

---

## Interfaces you depend on (freeze with P1 / P2)

**From P1 (`LabAdapter`)**  
`rebuild(scenario)` →  
`analyze(scenario) -> AnalyzeResult` →  
`validate(scenario, candidate) -> ValidateResult` →  
`analyze_for_guide(scenario, candidate) -> AnalyzeResult` (CWE, sink, taint for TSC)

**From P2 (`RepairAdapter`)**  
`generate(scenario, analyze) -> Candidate` →  
`refine(scenario, analyze, prev_candidate, prev_validate) -> Candidate`

Until those exist, your tests use stubs; do not block on real Docker.

---

## Weekly checkpoints

| Checkpoint | Done when |
|---|---|
| **A — Contracts** | Models agreed; PR note in team chat |
| **B — Resume skeleton** | One fake end-to-end path writes checkpoints + report |
| **C — CLI** | `repair` + `smoke-status` work on stubs |
| **D — Policy** | Attempt/timeout/accept behavior matches paper |
| **E — Mid-point** | Demo: runner drives one smoke CVE once P1/P2 stubs or real lab exist |
| **F — RQ4 ready** | Batch + metrics fields filled for vs-`run.py` comparison |

---

## PR habit

- Branch from `master`: already on `looprepair/control-plane`  
- Small PRs: contracts → artifacts → orchestrator → CLI → metrics  
- Do not edit `lab/` or `repair/` except interface discussions  
- No Cursor co-author trailers on commits  
