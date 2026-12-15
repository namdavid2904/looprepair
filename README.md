# LoopRepair

CS 520 team repo for replicating and extending the ICSE 2026 LoopRepair paper (VulnLoc+).

Installable Python package with a control-plane CLI, run-scoped checkpoints, typed lab and repair adapters, and an offline evaluation suite.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test
make lint
looprepair smoke-status
```

`smoke-status` exercises the orchestrator with fake adapters in a temporary directory. The `repair` and `batch` commands label fake lab outcomes as `validation=synthetic`. `--lab docker` runs `DockerLab` with the validation engine against the running LoopRepair container; `--bug-json` is then a container path and mock/openai repair reads a host `--repair-input`. See [the lab adapter guide](docs/LAB_ADAPTER.md#from-the-cli).

For `repair` and `batch`, exit `0` means there was no infrastructure error, even if no plausible candidate was found. Exit `1` indicates a run infrastructure failure, and exit `2` indicates invalid configuration or input. Use a new run ID when the source or configuration changes so the prior run stays available for audit.

## Evaluation suite

See [the experiment guide](docs/EXPERIMENTS.md) to plan campaigns, run offline fixtures, import existing run evidence, and review plausible patches.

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

## Repair adapter

See [the repair engine guide](docs/REPAIR_ENGINE.md) for the mock provider, OpenAI accounting, and orchestrator handoff.
