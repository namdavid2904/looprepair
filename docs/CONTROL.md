# Control plane

Nam owns the control plane: the stage machine, the CLI, run-scoped checkpoints, location prediction’s durable predict artifacts, and `report.json`. Lab and repair talk to this layer only through the frozen contracts. Location prediction’s model path also lives under repair and is owned by Nam.

## What it does

For one vulnerability the orchestrator runs a fixed stage order.

```text
rebuild → analyze → (generate | guide → refine) → validate → … → report
```

Every stage records wall time. On resume, analyze may be skipped when the analysis cache key still matches the current project, source hash, and config fingerprint. Generate and refine write attempt checkpoints so an interrupt does not throw away a finished model call. When location prediction is enabled, a matching predict checkpoint skips the first model call for that attempt. Validation outcomes decide whether to stop or refine, up to `max_attempts` from Settings.

Operators call `looprepair repair` for one case or `looprepair batch` for a JSONL list. A non-zero process exit means that run, or that batch row, actually failed.

## Packages

| Path | Role |
|---|---|
| `src/looprepair/contracts/` | Shared types such as `Scenario`, `Candidate`, `AnalyzeResult`, `ValidateResult`, `GuideSignals`, and `RunReport`. Change only with team agreement. |
| `src/looprepair/control/` | Settings, stop and refine policy, `ArtifactStore`, orchestrator, and the predict-checkpoint binder. |
| `src/looprepair/cli/` | Typer commands and the adapter registry for repair backends (`fake`, `mock`, `openai`) and labs (`fake`, `docker`). |

## Checkpoints under `runs/<project>/<vul_id>/<run_id>/`

| File | When it is written |
|---|---|
| `analyze.json`, `cache_key.txt` | After analyze, or reused when the cache key matches on resume |
| `llm_attempt_N.json` | Around each generate or refine attempt (one ledger row per attempt) |
| `location_predict_attempt_N.json` | After a successful location-prediction model call. Matching resume skips that call. |
| `candidate_attempt_N.json` | After generate or refine returns a candidate |
| `validate_attempt_N.json` | After validate |
| `report.json` | At the end of the run, with identity, timings, `llm_calls`, `final_outcome`, and errors |

`--no-resume` clears both the LLM ledger rows and the location-predict files for that run id. A fresh run on the same id therefore cannot reuse a stale predicted sequence.

## Config fingerprint

`Settings.config_fingerprint()` hashes the experiment-affecting settings fields, including `location_prediction` and `trace_ranking`. The fingerprint is stored on the report and included in the analyze cache key. Resuming with a different fingerprint fails loudly and asks for a new `run_id`. Ops-only fields such as `runs_dir` and `resume_by_default` are left out of the hash so changing the runs path or the resume toggle does not bust analysis cache by itself.

## Feature flags

The CLI exposes `--location-prediction` and `--trace-ranking`. Both default to off.

**Location prediction.** Nam’s path inside repair runs two model calls for the attempt. The first predicts a patch-hunk sequence. The second generates or refines the patched function using that sequence. Hunks come from `AnalyzeResult.metadata["vulnerable_locations"]` after lab analyze, or from an offline `RepairInput.vulnerable_hunks` list in tests. The control plane stores the predict result under `location_predict_attempt_N.json` and includes the flag in the fingerprint.

**Trace ranking.** At refine, repair ranks the previous candidate against `guide_baseline` before paying for another model call. The control plane still decides when to call `analyze_for_guide`.

Dollar accounting uses distinct provider operation ids ending in `-locpred` and `-patch`. The report field `llm_calls` still counts orchestrator attempt rows, not every raw provider completion.

## Resume behavior

1. The saved report fingerprint must match the current Settings fingerprint.
2. Analyze may be skipped when the cache key matches.
3. If a candidate exists for an attempt without a validate file, that candidate is re-validated only. No new model call.
4. Otherwise the attempt loop continues. A matching predict checkpoint skips the first model call for that attempt and goes straight to generate or refine.

## Related documents

- [diagrams/architecture.md](diagrams/architecture.md) for package diagram
- [diagrams/workflow.md](diagrams/workflow.md) for stage, predict, ranking, and resume graphs
- [TEAM.md](TEAM.md) for ownership
- [STRUCTURE.md](STRUCTURE.md) for layout
- [reproduce.md](reproduce.md) for regenerating report tables
- [LAB_ADAPTER.md](LAB_ADAPTER.md) for DockerLab
- [REPAIR_ENGINE.md](REPAIR_ENGINE.md) for generate, refine, location prediction, and OpenAI
- [EXPERIMENTS.md](EXPERIMENTS.md) for the offline evaluation suite
