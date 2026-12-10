# LoopRepair

CS 520 team repo for replicating and extending the ICSE 2026 LoopRepair paper (VulnLoc+).

This repo is **structure only** for now: folders map to the four roles. No implementation yet.

## Who owns what

| Person | Folder | Responsibility |
|---|---|---|
| **P0 — Control plane** | `src/looprepair/control/` | CLI, Scenario FSM, checkpoints, budgets, `report.json` |
| **P0 (leads shared schemas)** | `src/looprepair/contracts/` | Shared types every package must use (freeze before coding) |
| **P1 — Lab / validation** | `src/looprepair/lab/` | Docker lab: rebuild, analyze, validate, PoV/fuzz |
| **P2 — Repair / LLM** | `src/looprepair/repair/` + `prompts/` | Generate, refine, ranking, prompt text |
| **P3 — Platform / eval** | `src/looprepair/platform/` + `docs/` + CI later | Metrics, reproduce docs, tables, review log |
| **Everyone** | `tests/<same-name>/` | Tests live next to the package you own |

Full detail: [docs/TEAM.md](docs/TEAM.md) · layout: [docs/STRUCTURE.md](docs/STRUCTURE.md)

## Outside this repo

- Docker image `fino2020/looprepair:v1.0` (VulnLoc+, crepair, KLEE)
- Read-only upstream: https://github.com/Fino2020/LoopRepair
