# Repo structure

```
looprepair/
├── docs/
│   ├── TEAM.md          # roles and collaboration rules
│   └── STRUCTURE.md     # this file
├── src/looprepair/
│   ├── contracts/       # shared schemas (P0 leads; all agree)
│   ├── control/         # P0 — CLI, FSM, report
│   ├── lab/             # P1 — Docker rebuild / analyze / validate
│   ├── repair/          # P2 — LLM generate / refine / ranking
│   └── platform/        # P3 — metrics / eval helpers
├── prompts/             # P2 — prompt text from upstream
├── tests/
│   ├── control/         # P0
│   ├── lab/             # P1
│   ├── repair/          # P2
│   └── platform/        # P3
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
