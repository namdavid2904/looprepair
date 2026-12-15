# Repo structure

```
looprepair/
├── docs/
│   ├── TEAM.md           # roles
│   ├── STRUCTURE.md      # this file
│   ├── CONTROL.md        # orchestrator, CLI, resume, fingerprints
│   ├── LAB_ADAPTER.md    # DockerLab + ranking signals
│   ├── REPAIR_ENGINE.md  # generate / refine / location prediction / OpenAI
│   ├── EXPERIMENTS.md    # offline evaluation suite
│   └── reproduce.md      # regenerate final-report tables
├── src/looprepair/
│   ├── contracts/        # shared schemas (Nam leads; all agree)
│   ├── cli/              # Nam — commands and adapter registry
│   ├── control/          # Nam — FSM, checkpoints, report
│   ├── lab/              # Batuhan — Docker rebuild / analyze / guide
│   ├── repair/           # Gaurang — LLM generate / predict / refine / ranking
│   ├── validation/       # Aarya — apply patch + PoV
│   └── platform/         # Gaurang — metrics / campaigns
├── prompts/              # Gaurang — prompt text (record upstream commit)
├── experiments/
│   └── final-report-runs/  # committed smoke / RQ artifacts
├── tests/                # mirror package names
└── runs/                 # local outputs (gitignored when used)
```

## Data flow

```
control (Nam)
  → lab (Batuhan): rebuild / analyze / validate-via-injection / guide
  → repair (Gaurang): generate / location-predict / refine (+ ranking)
  → validation (Aarya): through LabAdapter.validate
  → report.json
  → platform (Gaurang): tables / metrics when importing runs
```
