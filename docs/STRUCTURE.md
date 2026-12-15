# Repository layout

```
looprepair/
├── docs/
│   ├── diagrams/
│   │   ├── architecture.md   # package diagram
│   │   └── workflow.md       # stage, predict, ranking, resume
│   ├── TEAM.md               # who owns what
│   ├── STRUCTURE.md          # this file
│   ├── CONTROL.md            # orchestrator, CLI, resume, fingerprints
│   ├── LAB_ADAPTER.md        # DockerLab and guide signals
│   ├── REPAIR_ENGINE.md      # generate, refine, location prediction, OpenAI
│   ├── EXPERIMENTS.md        # offline evaluation suite
│   └── reproduce.md          # regenerate final-report tables
├── src/looprepair/
│   ├── contracts/            # shared schemas (Nam leads, team agrees)
│   ├── cli/                  # Nam: commands and adapter registry
│   ├── control/              # Nam: FSM, checkpoints, report
│   ├── lab/                  # Batuhan: Docker rebuild, analyze, guide
│   ├── repair/               # Gaurang: base generate/refine, OpenAI, ranking
│   │                         # Nam: location_predict path and two-call engine wiring
│   ├── validation/           # Aarya: apply patch and PoV checks
│   └── platform/             # Gaurang: campaigns and metrics
├── prompts/                  # shared prompt text (record upstream commit when copying)
├── experiments/
│   └── final-report-runs/    # committed smoke and RQ artifacts
├── tests/                    # mirrors package names
└── runs/                     # local outputs (gitignored when used)
```

## Data flow

```
control (Nam)
  → lab (Batuhan): rebuild, analyze, guide
  → repair: generate / location predict (Nam) / refine and ranking (Gaurang helpers)
  → validation (Aarya) through LabAdapter.validate
  → report.json
  → platform (Gaurang) when importing runs into campaign tables
```

Diagrams with Mermaid graphs: [diagrams/architecture.md](diagrams/architecture.md), [diagrams/workflow.md](diagrams/workflow.md).
