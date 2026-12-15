# Package architecture

Typed packages under `src/looprepair/`. Packages talk only through frozen types in `contracts/`. The CLI builds adapters and hands them to the orchestrator. Nothing below control imports the CLI.

```mermaid
flowchart TB
  CLI["cli<br/>repair / batch / smoke-status"]
  ORCH["control<br/>Orchestrator, Settings, ArtifactStore"]
  CTR["contracts<br/>Scenario, Candidate, AnalyzeResult,<br/>ValidateResult, GuideSignals, RunReport"]

  LAB["lab<br/>DockerLab, guide signals"]
  REP["repair<br/>RepairEngine, OpenAIProvider,<br/>location_predict, ranking helpers"]
  VAL["validation<br/>apply patch, ASan, PoV replay"]
  PLAT["platform<br/>campaigns, import, metrics"]

  IMG["Docker image<br/>fino2020/looprepair:v1.0<br/>VulnLoc+ / CrashRepair / KLEE"]
  LLM["OpenAI Chat Completions<br/>gpt-4o-mini-2024-07-18"]
  RUNS["runs/&lt;project&gt;/&lt;vul_id&gt;/&lt;run_id&gt;/<br/>checkpoints + report.json"]
  CAMP["experiments/<br/>campaign tables"]

  CLI --> ORCH
  ORCH --> CTR
  LAB --> CTR
  REP --> CTR
  VAL --> CTR
  PLAT --> CTR

  ORCH --> LAB
  ORCH --> REP
  LAB --> VAL
  LAB --> IMG
  REP --> LLM
  ORCH --> RUNS
  PLAT --> RUNS
  PLAT --> CAMP
```

## Ownership on the diagram

| Box | Owner |
|---|---|
| `cli`, `control`, contracts lead, `repair/location_predict` | Nam |
| `lab` | Batuhan |
| `validation` | Aarya |
| `repair` base path, prompts, ranking helpers, OpenAI, `platform` | Gaurang |

## What each edge means

- **CLI → control.** Builds Settings, picks lab and repair adapters, starts one scenario or a batch JSONL.
- **control → lab.** `rebuild`, `analyze`, `analyze_for_guide`, `validate`.
- **control → repair.** `generate` and `refine`. When `location_prediction` is on, repair runs predict then patch inside that call.
- **lab → validation.** DockerLab injects `ValidationEngine` for PoV checks under the run folder.
- **control → runs/.** Attempt checkpoints and `report.json`. Resume reads the same tree.
- **platform → runs/.** Offline import only. No Docker and no live model calls from the experiment CLI.
