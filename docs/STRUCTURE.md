# Repo structure

```
looprepair/
├── docs/
│   ├── TEAM.md          # roles and collaboration rules
│   └── STRUCTURE.md     # this file
├── src/looprepair/
│   ├── contracts/       # shared schemas (P0 leads; all agree)
│   ├── cli/             # P0 — command entry points and adapter registry
│   ├── control/         # P0 — orchestrator FSM, checkpoints, report
│   ├── lab/             # P1 — Docker rebuild / analyze / validate
│   ├── repair/          # P2 — LLM generate / refine / ranking
│   ├── validation/      # P1 — validation engine and run-scoped evidence
│   └── platform/        # P3 — metrics / eval helpers
├── prompts/             # P2 — prompt text from upstream
├── tests/
│   ├── cli/             # P0
│   ├── control/         # P0
│   ├── lab/             # P1
│   ├── repair/          # P2
│   ├── platform/        # P3
│   └── validation/      # P1
└── runs/                # local outputs only (gitignored when used)
```

## Data flow (when implementation starts)

```
control (P0)
  → lab (P1): rebuild / analyze / validate
  → repair (P2): generate / refine
  → report.json
  → platform (P3): tables / metrics
```
