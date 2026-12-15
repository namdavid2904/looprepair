# Repair workflows

Stage machine for one vulnerability. Wall time is recorded per stage. Checkpoints live under `runs/<project>/<vul_id>/<run_id>/`.

## Happy path (flags off)

Default smoke matches the paper’s without-both setup: `--location-prediction` and `--trace-ranking` are off.

```mermaid
flowchart TD
  start([looprepair repair]) --> rebuild[lab.rebuild]
  rebuild --> analyze[lab.analyze]
  analyze --> gen[repair.generate]
  gen --> cand["candidate_attempt_N.json"]
  cand --> val[lab.validate]
  val --> stop{should_stop?}
  stop -->|accept / give up| report[report.json]
  stop -->|refine| guide[lab.analyze_for_guide]
  guide --> refine[repair.refine]
  refine --> cand
```

## Location prediction on

Nam’s path. LLM #1 predicts a patch-hunk sequence. LLM #2 emits `patched_function` using that sequence. Hunks come from analyze metadata `vulnerable_locations` (CrashRepair `localization.json`) or offline `RepairInput.vulnerable_hunks`.

```mermaid
flowchart TD
  analyze[lab.analyze<br/>vulnerable_locations] --> predict{location_predict<br/>checkpoint exists?}
  predict -->|yes, resume| patch[LLM #2 patch generate/refine]
  predict -->|no| loc[LLM #1 predict sequence]
  loc --> save["location_predict_attempt_N.json"]
  save --> patch
  patch --> cand["candidate_attempt_N.json"]
  cand --> val[lab.validate]
```

Dollar accounting uses distinct provider operation ids `{op}-locpred` and `{op}-patch`. `report.llm_calls` still counts one orchestrator attempt row per generate or refine.

## Trace ranking on

At refine only. Repair ranks the previous candidate against `guide_baseline` before paying for another model call. Control still decides when to call `analyze_for_guide`.

```mermaid
flowchart TD
  fail[validate not accept] --> guide[lab.analyze_for_guide]
  guide --> rank{trace_ranking?}
  rank -->|on| score[rank vs guide_baseline]
  score --> keep{keep candidate?}
  keep -->|yes| refine[repair.refine LLM]
  keep -->|no| next[next policy / stop]
  rank -->|off| refine
```

## Resume

Fingerprint must match. `--no-resume` clears LLM ledger rows and location-predict files for that run id.

```mermaid
flowchart TD
  resume([same run_id --resume]) --> fp{fingerprint matches?}
  fp -->|no| fail[fail loud: new run_id]
  fp -->|yes| cache{analyze cache key matches?}
  cache -->|yes| skipA[skip analyze]
  cache -->|no| runA[lab.analyze]
  skipA --> orphan{candidate without validate?}
  runA --> orphan
  orphan -->|yes| reval[validate only, no new LLM]
  orphan -->|no| loop[continue attempt loop]
  loop --> pred{predict checkpoint for attempt?}
  pred -->|yes| skipP[skip LLM #1]
  pred -->|no| pay[pay for predict if flag on]
  skipP --> gen[generate or refine]
  pay --> gen
```

## Batch

`looprepair batch` walks a JSONL list. Each row gets its own work dir and run folder. The process exit reflects whether any row failed. A report storage failure exits 1. A work-directory or batch-root creation failure exits 2.
