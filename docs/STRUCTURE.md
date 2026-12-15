# Repo structure

```
looprepair/
├── docs/
│   ├── TEAM.md          # roles and collaboration rules
│   └── STRUCTURE.md     # this file
├── src/looprepair/
│   ├── contracts/       # shared schemas (P0 leads; all agree)
│   ├── cli/             # command entry points and adapter registry
│   ├── control/         # orchestrator, checkpoints, reports
│   ├── lab/             # P1 — Docker rebuild / analyze / validate
│   ├── repair/          # P2 — LLM generate / refine / ranking
│   ├── validation/      # validation engine and run-scoped evidence
│   └── platform/        # P3 — metrics / eval helpers
├── prompts/             # P2 — prompt text from upstream
├── tests/
│   ├── cli/             # offline command and exit-contract tests
│   ├── control/         # P0
│   ├── lab/             # P1
│   ├── repair/          # P2
│   ├── platform/        # P3
│   └── validation/      # validation fixtures and artifact tests
└── runs/                # local outputs only (gitignored when used)
```

## Current data flow

```
CLI → control orchestrator
  → LabAdapter: rebuild / analyze / validate / analyze_for_guide
  → RepairAdapter: generate / refine with GuideSignals
  → runs/<project>/<vul_id>/<run_id>/report.json
  → evidence envelope → platform: SQLite, tables, metrics, and review packets
```

The offline CLI uses the fake lab. The recorded campaign importer consumes existing v2 evidence. See the [experiment handoff](EXPERIMENTS.md#dependencies-and-phase-2-handoff) for the remaining production work.
