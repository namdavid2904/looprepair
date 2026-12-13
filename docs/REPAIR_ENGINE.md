# Repair engine

The repair package adds a concrete `RepairAdapter`, a deterministic fixture provider, and an OpenAI text transport. The adapter generates one candidate per call from a caller-approved function and a benign behavioral requirement. Nam owns dispatch and checkpoints, Batuhan owns analysis and ranking, and Aarya owns validation and artifacts. The shared contracts and teammate packages are unchanged.

## Upstream reference

The reference is LoopRepair at `d71a9387e2e793b9764c007edd17bdebfb8c3c81`. GitHub reports no repository license and the pinned tree contains a license only for the vendored Tree-sitter grammar. This branch uses the upstream behavior and paper as references and contains an independently written adapter. [Pinned source tree](https://github.com/Fino2020/LoopRepair/tree/d71a9387e2e793b9764c007edd17bdebfb8c3c81) · [LoopRepair paper](https://arxiv.org/html/2512.20203v1)

| Reference inspected | What carries over |
| --- | --- |
| `src/looprepair/LLMRepair.py` | Separate model transport, initial candidate generation, and refinement. The transport uses Chat Completions, and responses become typed team `Candidate` objects. |
| `src/prompt/` entries and the paper’s generation stage | An explicit input and output boundary. The adapter uses a separate scoped prompt and validates its JSON output. |
| `src/looprepair/run.py`, `candidate.py`, and Sections 3 and 4.3 of the paper | The controller owns candidate selection and iteration. The paper uses five candidates per round for three rounds. The current frozen team protocol returns one candidate per call, so the adapter performs a single generation or refinement per invocation. |
| `location.py` and the published ablation study | Requested flags are carried as metadata. Location prediction is unavailable in this adapter, and a ranking attestation belongs to the ranking component. |

Function extraction from the benchmark, upstream prompt execution, PoV reproduction, and taint-guided workflows are outside this adapter’s scope. The implemented regression workflow supports offline integration and approved defensive edits. It does not establish behavioral equivalence to upstream or validate an ablation fallback. No upstream code or prompts were redistributed.

## Setup and offline checks

Use Python 3.11, the CI version.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make lint test
ruff format --check src/looprepair/repair tests/repair
```

The tests use benign functions and simulated provider responses. Three compatibility tests require the independent experiment package. A fourth also uses the artifact store from validation PR #4. To reproduce the combined checks, start from a committed repair-engine branch in this clone with the two referenced commits fetched. [Validation PR #4](https://github.com/namdavid2904/looprepair/pull/4)

```bash
repair_python="$PWD/.venv/bin/python"
integration_dir="$(mktemp -d /tmp/looprepair-combined.XXXXXX)"
git worktree add --detach "$integration_dir" 2f974d101d00777b41a44d64794f40f0f42edbc3
git diff origin/master..feat/repair-engine -- src/looprepair/repair tests/repair |
  git -C "$integration_dir" apply
git diff 00a78c318b3e739560ba977bb438825ca4f6d2c9..3a8b52e909d574fa2baf240246cef3bff6e0d9f4 -- src/looprepair/validation |
  git -C "$integration_dir" apply
(
  cd "$integration_dir"
  PYTHONPATH=src "$repair_python" -m pytest -q tests/control tests/platform tests/repair
)
```

## Handoff for Nam

Instantiate `RepairEngine(settings, provider, approved_input)`. Use a stable `EngineSettings.run_id` per campaign, arm, runner, and trial namespace. The engine hashes this ID with the case identity and attempt to obtain a stable operation ID. Use the same namespace after resumption, and create a new namespace for deliberately separate trials. Persist the candidate before advancing to validation. If a paid response closed the operation before the candidate checkpoint was written, accounting refuses another call for that operation. Surface the checkpoint gap for reconciliation.

```python
from pathlib import Path

from looprepair.contracts.models import AnalyzeResult, Scenario
from looprepair.repair import EngineSettings, MockProvider, RepairAdapter, RepairEngine, RepairInput

inputs = {
    ("example", "sum-regression"): RepairInput(
        source="int total(int a, int b) { return a - b; }",
        expected_behavior="Return the sum of the two operands.",
        first_line=1,
        source_file="src/total.c",
    )
}
provider = MockProvider(
    '{"patched_function":"int total(int a, int b) { return a + b; }"}'
)
adapter: RepairAdapter = RepairEngine(
    EngineSettings(run_id="example-smoke", max_attempts=3),
    provider,
    lambda project, case_id: inputs.get((project, case_id)),
)
case = Scenario(
    project="example",
    vul_id="sum-regression",
    bug_json=Path("example.json"),
    work_dir=Path("runs/example"),
)
candidate = adapter.generate(case, AnalyzeResult(ok=True))
assert candidate.metadata["usage"]["requests"] == 0
```

`generate` uses the analysis readiness bit and the approved-input resolver. `refine` accepts a candidate from the same run, case, source context, and requested configuration after compilation fails or validation remains unsuccessful. It sends the previous candidate and a short fixed outcome summary. Paths on `Scenario` and `AnalyzeResult`, raw validation diagnostics, and developer-fix artifacts remain with their respective components. Provide a source-relative `source_file` and `first_line` for validation. The source filename stays local in `Candidate.metadata["file"]`, and the returned range describes the original supplied function. It is independent of patch-hunk prediction.

Handle `RepairError.category.name` as a stable failure category. If `usage` is present, record its attempted requests and retries even when candidate parsing fails. Sum known tokens as known coverage, preserve missing fields, and track unresolved reservations separately from settled cost estimates. `request_timeout_seconds` is the HTTPS socket timeout. The case deadline, elapsed monotonic time, work scheduling, and checkpoint state belong to the orchestrator.

## OpenAI and the experiment budget

The provider uses the text-only Chat Completions API with one completion, standard service tier, explicit output limits, and response-model checking. It reads `OPENAI_API_KEY` from the local process environment. The experiment suite’s ignored `.env` can supply those values through a trusted local launcher. Keep `OPENAI_MODEL` unset or set to the exact configured snapshot. The local file was verified to contain a credential and the generic `gpt-4o-mini` alias. The application rejects an alias when its configuration pins `gpt-4o-mini-2024-07-18`. For a deliberate model change, use a supported snapshot and supply its verified context window and pricing. [Chat Completions API](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)

The public model reference lists a 128,000-token context window for the pinned snapshot. OpenAI lists standard rates of $0.15 per million uncached input tokens and $0.60 per million output tokens and lists January 14, 2027 as the scheduled shutdown. Account-specific access was untested. [Model reference](https://developers.openai.com/api/docs/models/gpt-4o-mini) · [Pricing](https://developers.openai.com/api/docs/pricing?latest-pricing=standard&latest-pricing-expanded=true) · [Deprecations](https://developers.openai.com/api/docs/deprecations)

With both PRs integrated, pass the same PR #3 `Budget` instance or the same configured SQLite ledger to each OpenAI client:

```python
from looprepair.platform.experiment_budget import Budget
from looprepair.repair import OpenAIProvider, OpenAISettings

# campaign_model is plan.conditions.model. rates are dated, verified Standard rates.
settings = OpenAISettings.model_validate(campaign_model.model_dump())
ledger = Budget(shared_ledger_path, campaign_model, rates, phase_limit_microdollars)
provider = OpenAIProvider(settings, ledger)
```

Each request requires a reservation against the complete context-window bound plus the configured maximum output. Every confirmed rate-limit retry gets a separate reservation. Quota, credential, and model errors close the logical operation. Definitively rejected requests without usage retain a conservative estimate. An ambiguous response, timeout or model mismatch holds the reservation and prevents further funded requests through that ledger until reconciliation. The provider never bypasses reservations for automatic HTTP or SDK retries. Use one ledger for the funded phase and reconcile held requests before attempting new ones. Usage and price estimates remain subject to provider billing.

The repair branch declares the accounting protocol structurally, so it imports independently of PR #3 and introduces no separate ledger. The combined test at `2f974d1` used a temporary $0.25 test ledger and simulated HTTP responses to verify retries, deduplication, unresolved charges, and schema compatibility. No paid request used the optional $0.25 verification allocation.

## Experiment integration

| Experiment | Available now | Remaining handoff |
| --- | --- | --- |
| 1. Smoke | Mock generation/refinement, typed candidates, and provider usage metadata | Nam wires lifecycle and checkpoints, Batuhan supplies approved analysis, and Aarya supplies final validation evidence before the smoke comparison receives genuine records. |
| 2. Plausibility | Stable per-case request and candidate IDs, failure categories, and credit accounting | The orchestrator supplies the round and candidate policy; the lab and validation producers supply run reports across the fixed cohort. |
| 3. Correctness | A stable candidate ID, function range and source file, plus an artifact-store compatibility test | PR #4 supplies `patch`, `patch_sha256`, and `validation` on validation results. The orchestrator forwards those references to PR #3. Independent reviewers supply human verdicts using their separate developer-fix references. |
| 4. Ablation | The repair engine reads requested flags; a location-enabled request fails before generation and ranking remains unattested | The location producer and Batuhan’s ranking component must supply effective-feature attestations and verified behavior for each condition. PR #3 requires both effective values as booleans and rejects this adapter’s partial attestation. |
| 5. Runners | Request, retry and token counts and model identity for the team side | Nam records per-case timing and checkpoint outcomes; both producers supply matched plan conditions and equivalent approved execution evidence. |

In PR #3, map `Candidate.metadata["usage"]` fields `actual_model`, `input_tokens`, `output_tokens`, `retries`, and `estimated_cost_microdollars` to the observation’s `Usage` object after aggregating all attempts. Map `requests` to `RunReport.llm_calls`. Attach unresolved reservations separately in the originating telemetry. Pass `candidate_id` and `attempt` to `CandidateEvidence` along with the persisted patch digest and artifact references. Populate `effective_features` from actual producers. Unavailable evidence remains unavailable in Phase 1 reporting.
