# Control plane

Nam owns this package: the stage machine, CLI, run-scoped checkpoints, and `report.json`. Lab and repair only talk to it through frozen contracts.

## What it does

For one bug, the orchestrator walks:

```text
rebuild → analyze → (generate | guide→refine) → validate → … → report
```

Each stage is timed. Analyze can be skipped on resume when the analysis cache key still matches. Generate and refine leave attempt checkpoints so a crash mid-run does not throw away finished LLM work. Validation outcomes decide stop vs refine (max attempts from Settings).

From the outside it is `looprepair repair` for one case or `looprepair batch` for a JSONL list. Non-zero exit means that run (or a batch row) actually failed.

## Packages

| Path | Role |
|---|---|
| `src/looprepair/contracts/` | Shared types (`Scenario`, `Candidate`, `AnalyzeResult`, `ValidateResult`, `GuideSignals`, `RunReport`). Change only with the team. |
| `src/looprepair/control/` | Settings, policy, `ArtifactStore`, orchestrator, predict-checkpoint binder. |
| `src/looprepair/cli/` | Typer entry points and adapter registry (`fake` / `mock` / `openai`, `fake` / `docker` lab). |

## Checkpoints under `runs/<project>/<vul_id>/<run_id>/`

| File | Written when |
|---|---|
| `analyze.json`, `cache_key.txt` | After analyze (or reused on cache hit) |
| `llm_attempt_N.json` | Around each generate/refine attempt (one row per attempt) |
| `location_predict_attempt_N.json` | After a successful location-prediction LLM call (skipped on matching resume) |
| `candidate_attempt_N.json` | After generate/refine returns a candidate |
| `validate_attempt_N.json` | After validate |
| `report.json` | End of run (identity, timings, `llm_calls`, `final_outcome`, errors) |

`--no-resume` clears LLM ledger rows and location-predict files for that run id so a fresh run cannot reuse a stale sequence.

## Config fingerprint

`Settings.config_fingerprint()` hashes experiment-affecting fields (including `location_prediction` and `trace_ranking`). It is stored on the report and folded into the analyze cache key. Resume with a different fingerprint fails loud (`use a new run_id`). Ops-only fields (`runs_dir`, `resume_by_default`) are excluded so path and resume toggles do not bust the cache.

## Feature flags

CLI: `--location-prediction` / `--trace-ranking` (default off).

- **Location prediction** — repair runs LLM #1 (predict hunk sequence) then LLM #2 (patch). Needs `vulnerable_locations` from analyze (lab) or offline `RepairInput.vulnerable_hunks`. Control only owns the predict checkpoint and fingerprinting the flag.
- **Trace ranking** — repair ranks at refine using `guide_baseline`; control still decides when to call `analyze_for_guide`.

Dollar accounting uses distinct provider `operation_id`s (`…-locpred`, `…-patch`). `report.llm_calls` still counts orchestrator attempt rows, not raw provider calls.

## Resume in one line

Fingerprint must match → maybe skip analyze → if a candidate exists without validate, re-validate only → else continue attempts; a saved predict checkpoint skips re-paying LLM #1 for that attempt.

## Related docs

- [TEAM.md](TEAM.md) — ownership
- [STRUCTURE.md](STRUCTURE.md) — layout
- [reproduce.md](reproduce.md) — how to regenerate report tables
- [LAB_ADAPTER.md](LAB_ADAPTER.md) — DockerLab
- [REPAIR_ENGINE.md](REPAIR_ENGINE.md) — generate / refine / OpenAI
- [EXPERIMENTS.md](EXPERIMENTS.md) — offline evaluation suite
