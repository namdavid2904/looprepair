# Repair engine

The repair package adds a concrete `RepairAdapter`, a deterministic fixture provider, and an OpenAI text transport. The adapter generates one candidate per call from a caller-approved function and a benign behavioral requirement. Nam owns dispatch and checkpoints, Batuhan owns analysis and ranking, and Aarya owns validation and artifacts.

## Upstream use and distribution

The reference is LoopRepair at `d71a9387e2e793b9764c007edd17bdebfb8c3c81`. GitHub reports no repository license, release, or tag. The only license notice found in the pinned tree applies to the vendored Tree-sitter C grammar. The paper’s arXiv copy is CC BY 4.0. Treat the paper, upstream source and prompts, and bundled dependencies as separately licensed materials. [Pinned source tree](https://github.com/Fino2020/LoopRepair/tree/d71a9387e2e793b9764c007edd17bdebfb8c3c81) · [Paper and license](https://arxiv.org/html/2512.20203v1) · [GitHub licensing guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)

| Use | Finding |
| --- | --- |
| Local research reproduction | The authors document a separate upstream checkout and publish `fino2020/looprepair:v1.0` on Docker Hub. The registry reported `linux/amd64` and tag digest `sha256:487d54cd6d8f5dce2c897c7d4f2e7218a42f31d9acb98eec2c7ee52f113c6cef` on December 13, 2026. This verifies distribution metadata. Runtime behavior and image licensing remain unverified. |
| Reference an external installation | Keep the installation separate and ingest existing reports through PR #3. Record source SHA, image digest, platform, settings, and evidence references. This path requires no upstream source or prompt files in the team repository. |
| Redistribute upstream source, prompts, or images | No applicable redistribution grant was found. Obtain written permission for the specific files or image parts and confirm the terms for bundled dependencies before republishing. |
| Modify and redistribute upstream implementation | Obtain an explicit grant for modification and publication of derivative code or prompts. The paper identifies corresponding authors Xiaobing Sun (`xbsun@yzu.edu.cn`) and Sicong Cao (`sicong.cao@njupt.edu.cn`). |

[Artifact documentation](https://github.com/Fino2020/LoopRepair/blob/d71a9387e2e793b9764c007edd17bdebfb8c3c81/README.md) · [Registry tag metadata](https://hub.docker.com/v2/repositories/fino2020/looprepair/tags/v1.0/) · [Corresponding authors](https://arxiv.org/html/2512.20203v1)

### Methodological fidelity

| Dimension | Classification | Evidence or remaining gap |
| --- | --- | --- |
| Repair responsibilities | Compatible interface only | Initial generation and refinement return the frozen team `Candidate`. The published stages include localization and patch selection, which have separate owners here. |
| Input and output | Intentional deviation | Upstream uses localization and paper-specific prompts. The adapter takes a caller-approved function, a benign regression requirement, and normalized feedback, then parses one JSON function. |
| Snapshot identity against PR #3 | Verified equivalent | The planned snapshot, the local configuration, and the model ID returned by the live probe matched exactly. This check applies to the team’s snapshot identity. |
| Upstream decoding and prompt settings | Unverified | At the pinned commit, `LLMRepair.py` selects the generic `gpt-4o-mini` alias and its Chat Completions calls omit explicit temperature, top-p, seed, and output caps. The published experiment’s effective defaults and snapshot remain unresolved. |
| Candidate and iteration policy | Blocked by another component | Section 4.3 reports five candidates each round for three rounds. This adapter emits one candidate per invocation. Nam and Batuhan need to supply the round, candidate, selection, and stopping policy. |
| Component boundaries | Compatible interface only | The control, repair, lab, validation, and report contracts compose in synthetic tests. Production execution still needs Nam’s control plane and the lab interfaces. |
| Validation assumptions | Compatible interface only | PR #4 emits the planned policy ID `compile-and-all-original-povs`, baseline confirmation, patch digest, and validation reference. The paper also discusses additional fuzz-generated checks. Report that coverage separately and verify real parity before interpreting results. |
| Equivalent experiment conditions | Unverified | Registry digest and platform are available. Both producers must attest benchmark revision, immutable image, model and decoding settings, budgets, resource limits, and validation policy. |
| Ablation | Blocked by another component | This adapter rejects requests that enable location prediction or trace ranking. The ranking producer supplies its effective flag. Verified disabled-stage behavior is still required for all four arms. |
| Orchestration and timing | Unverified | Upstream documents Ubuntu 22.04 under WSL2 and Python 3.9.11. PR #3’s SQLite state checkpoints evidence ingestion. Nam’s production stages, setup exclusion, interruption, and recovery still need measurement under matched conditions. |
| Research-relevant generation differences | Intentional deviation | Scoped defensive inputs, explicit caps, strict response parsing, and conservative request accounting are implemented for this adapter. Function extraction and the original location- and trace-guided method remain outside its implementation. |

[Published methodology, Sections 3 and 4](https://arxiv.org/html/2512.20203v1#S3) · [Pinned repair module](https://github.com/Fino2020/LoopRepair/blob/d71a9387e2e793b9764c007edd17bdebfb8c3c81/src/looprepair/LLMRepair.py)

### External evidence handoff

PR #3 already imports recorded evidence. Keep any authorized upstream installation outside the team checkout and give the original evidence producer a unique per-case source run ID. Preserve a manifest alongside the source reports with the artifact SHA, immutable image reference, execution platform, benchmark revision, requested and effective settings, model identity, case timing scope, and result artifact references. The importer accepts `upstream-untouched` or `upstream-adapted`; record the adapter revision for an adapted run and keep the original reports available. Template values and model defaults are insufficient for RQ4 matching. The team adapter does not launch the external artifact. [PR #3 import guide](https://github.com/namdavid2904/looprepair/blob/e565915b30db9e72676885a59e11d2d545d40464/docs/EXPERIMENTS.md#importing-existing-run-evidence)

Use `fino2020/looprepair@sha256:487d54cd6d8f5dce2c897c7d4f2e7218a42f31d9acb98eec2c7ee52f113c6cef` in the evidence plan only when it matches the producer’s recorded image. The existing PR #3 plan uses a mutable tag as its planning default.

## Setup and offline checks

Use Python 3.11, the CI version.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make lint test
ruff format --check src/looprepair/repair tests/repair
```

Four compatibility tests require the independent experiment package. A fifth also uses the run-scoped artifact store from validation PR #4. The combined check on macOS collected the local process-driving validation tests. Their existing prerequisite guard skipped them because GNU `timeout` was absent. [Validation PR #4](https://github.com/namdavid2904/looprepair/pull/4)

```bash
integration_dir="$(mktemp -d /tmp/looprepair-combined.XXXXXX)"
git worktree add --detach "$integration_dir" feat/repair-engine
git diff --binary 4458f938934a0fdafbd4df3a64b02c1c99165f24..eae9f0d0626d984f6b7410c8bc5fc17a92848c79 \
  | git -C "$integration_dir" apply
(
  cd "$integration_dir"
  python3.11 -m venv .venv
  .venv/bin/python -m pip install -e '.[dev]'
  .venv/bin/python -m pytest -ra tests/repair/test_experiment_integration.py
  .venv/bin/ruff check src tests
)
```

## Handoff for Nam

Instantiate `RepairEngine(settings, provider, approved_input)`. Use `Scenario.run_id` as the authoritative repair-run identity. Its scope is `(project, vul_id, run_id)`, and the operation hash includes that scope and the candidate attempt. Keep all three components fixed across a restart. A candidate carries `scenario_run_id`, `operation_id`, and `candidate_id`. Persist candidate and report checkpoints under that same run scope, and set `Observation.source_run_id = RunReport.run_id`. The report’s `experiment_id` identifies the enclosing campaign.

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
    EngineSettings(max_attempts=3),
    provider,
    lambda project, case_id: inputs.get((project, case_id)),
)
case = Scenario(
    project="example",
    vul_id="sum-regression",
    run_id="example-smoke",
    bug_json=Path("example.json"),
    work_dir=Path("runs/example"),
)
candidate = adapter.generate(case, AnalyzeResult(ok=True))
assert candidate.metadata["usage"]["requests"] == 0
```

`generate` uses the analysis readiness bit and the approved-input resolver. `refine` accepts a candidate from the same run, case, source context, and requested configuration after compilation fails or validation remains unsuccessful. It sends the previous candidate and a short fixed outcome summary. Paths on `Scenario` and `AnalyzeResult`, raw validation diagnostics, and developer-fix artifacts remain with their respective components. Provide a source-relative `source_file` and `first_line` together. The engine raises `CONTEXT_UNAVAILABLE` before calling a provider if location is missing or incomplete. The built-in mock may use a wholly unlocated function. The source filename stays local in `Candidate.metadata["file"]`, and the returned range describes the original supplied function. It is independent of patch-hunk prediction.

Candidate parsing preserves the supplied function’s whitespace, including leading indentation and trailing newlines. Blank text, Markdown fences, and embedded NUL characters are rejected.

The shared `RepairAdapter` exposes keyword-only `attempt` on both methods. A positional `generate(scenario, analyze)` starts at attempt 1, and a positional `refine(scenario, analyze, candidate, validation)` defaults to the candidate’s attempt plus one. For candidate rounds and recovery, Nam passes the checkpointed attempt explicitly. When refining a selected earlier candidate, the explicit attempt must be greater than that candidate’s attempt. The control plane owns the monotonically increasing candidate attempt, round membership, checkpointing, and stopping conditions. Provider retries stay within the same operation. A new candidate attempt uses a new operation ID.

The control plane may pass its typed handoff as `refine(scenario, analyze, candidate, validation, guide, attempt=attempt)`, where `guide` is a `GuideSignals` value from the lab. The current prompt uses normalized validation feedback. Enabling `trace_ranking` or `location_prediction` raises `FEATURE_UNAVAILABLE` before provider dispatch. When both options are off, this adapter attests that it ran no location prediction and leaves trace-ranking attestation to the producer.

For a settled paid reply that cannot be parsed, persist the failure category, attempt, operation ID, and usage from `RepairError` before advancing. Restart at the checkpointed next attempt if policy permits. Repeating a settled attempt is denied by the ledger. An ambiguous request stops progress until reconciliation. If the worker exits after the ledger settles and before the failure or candidate checkpoint is durable, reconcile with the ledger and the control-plane checkpoint before assigning another attempt. The engine has no unattended retry for malformed candidates.

Handle `RepairError.category.name` as a stable failure category. If `usage` is present, record its attempted requests and retries even when candidate parsing fails. Sum known tokens as known coverage, preserve missing fields, and track unresolved reservations separately from settled cost estimates. `request_timeout_seconds` is the HTTPS socket timeout. The case deadline, elapsed monotonic time, work scheduling, and checkpoint state belong to the orchestrator.

## OpenAI and the experiment budget

The provider uses text-only Chat Completions with one completion, standard service tier, explicit output limits, and response-model checking. It reads `OPENAI_API_KEY` from the process environment. The ignored local `.env` was verified to contain a credential and the exact configured model `gpt-4o-mini-2024-07-18`. A trusted local launcher can supply those variables. The default experiment plan pins temperature 1.0, top-p 1.0, 2,048 output tokens, a 60-second socket timeout, and at most one retry per operation. [Chat Completions API](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)

As checked on December 13, 2026, OpenAI lists a 128,000-token context window, standard rates of $0.15 per million uncached input tokens and $0.60 per million output tokens, and a scheduled shutdown of January 14, 2027. OpenAI lists `gpt-6-luna` as the successor. Any model change requires a separately labeled experiment configuration with fresh pricing and endpoint verification. [Model reference](https://developers.openai.com/api/docs/models/gpt-4o-mini) · [Pricing](https://developers.openai.com/api/docs/pricing?latest-pricing=standard&latest-pricing-expanded=true) · [Deprecations](https://developers.openai.com/api/docs/deprecations)

With both PRs integrated, pass the same PR #3 `Budget` instance or the same configured SQLite ledger to each OpenAI client:

```python
from looprepair.platform.experiment_budget import Budget
from looprepair.repair import OpenAIProvider, OpenAISettings

# campaign_model is plan.conditions.model. rates are dated, verified Standard rates.
settings = OpenAISettings.model_validate(campaign_model.model_dump())
ledger = Budget(shared_ledger_path, campaign_model, rates, phase_limit_microdollars)
provider = OpenAIProvider(settings, ledger)
```

Each request requires a reservation against the complete context-window bound plus the configured maximum output. Every confirmed rate-limit retry gets a separate reservation. Quota, credential, and model errors close the logical operation. Settle known rejected requests using validated provider token usage if present. Exact status/code pairs that establish pre-admission rejection settle at zero when usage is absent. An otherwise confirmed rejection without usage keeps the conservative reservation estimate. Invalid usage data or unknown outcomes stay pending. An ambiguous response, timeout or model mismatch holds the reservation and prevents further funded requests through that ledger until reconciliation. The provider never bypasses reservations for automatic HTTP or SDK retries. Use one ledger for the funded phase and reconcile held requests before attempting new ones. Usage and price estimates remain subject to provider billing.

If the ledger returns incompatible caps before dispatch, the provider settles the reservation as failed with zero tokens and reports `CONFIGURATION`. The ledger keeps the failed attempt record and releases the budget hold. A failed settlement reports `BUDGET_UNRESOLVED` and preserves the hold for reconciliation.

Standalone tests use an in-tree ledger double to check this lifecycle, including whether a subsequent authorized operation can proceed. Integration tests use PR #3’s real ledger with simulated HTTP responses to verify retries, deduplication, and unresolved charges.

### Live connectivity receipt

On December 13, 2026, `OpenAIProvider.check_model_access()` authenticated successfully using the read-only model metadata endpoint. One benign completion then returned the exact configured snapshot and the expected `OK`. The probe used temperature 0, top-p 1.0, eight maximum output tokens, a 15-second socket timeout, and zero retries. No benchmark or repair content was sent. [Model metadata endpoint](https://developers.openai.com/api/reference/resources/models/methods/retrieve)

The single-request reservation was $0.019205 within the authorized $0.25 suballocation. OpenAI reported 23 input tokens and one output token. At the verified rate, the estimate was $0.00000405 before rounding. The PR #3 ledger recorded $0.000005 with zero outstanding reservations. Count that amount against the $2.00 Phase 1 allowance. The receipt is in the ignored `runs/provider-connectivity/phase1-connectivity.sqlite3` ledger. Provider billing remains the source for the exact charge. The probe is connectivity evidence only.

## Experiment integration

Master at `4f15064` provides PR #6’s v2 contracts and checkpoint store. The concrete runner is pending. Lab PR #2 at `e2b32e4` provides scripts and historical results. Ranking PR #7 at `3d20a89` provides a standalone function on `GuideSignals`; the concrete lab producer and runtime wiring are pending. Validation PR #4 at `2934635` supplies the run-scoped validation and artifact interfaces. PR #3 at `e565915` supplies v2 evidence import and campaign reporting. [Validation PR #4](https://github.com/namdavid2904/looprepair/pull/4) · [Experiment PR #3](https://github.com/namdavid2904/looprepair/pull/3)

| Experiment | Ready now | Dependency before genuine execution or interpretation |
| --- | --- | --- |
| 1. Smoke | Experiment plan, Table 2 comparison, candidate, and usage interfaces | Nam wires the lifecycle and checkpointing. Batuhan and Aarya supply approved analysis and validation evidence for the fixed cases. Confirm the pinned upstream reference conditions before interpreting agreements. |
| 2. Plausibility | Cohort selection, report importer, stable IDs, and accounting | Nam and Batuhan supply the round and selection policy. Batuhan and Aarya confirm baselines and validation coverage for the cohort. |
| 3. Correctness | Review packet and artifact schemas, digest and source range verified with fixtures | Nam forwards PR #4’s `patch`, `patch_sha256`, and `validation` references. Reviewers need genuine candidates, verified developer fixes, and independent verdicts. |
| 4. Ablation | Four planned arms and explicit errors for unsupported location and ranking options in this adapter | The location and ranking producers must supply verified fallback behavior and attest to both effective flags. PR #3 rejects partial attestations. Nam enforces otherwise identical conditions. |
| 5. Runners | Planned paired metrics, model usage, and an immutable upstream image reference | Nam records comparable setup, case timing, and checkpoint outcomes. Both producers must attest to matching conditions and disclose their runner provenance before paired inference. |

In PR #3, map `Candidate.metadata["usage"]` fields `actual_model`, `input_tokens`, `output_tokens`, `retries`, and `estimated_cost_microdollars` to the observation’s `Usage` object after aggregating all attempts. Map `requests` to `RunReport.llm_calls`. Attach unresolved reservations separately in the originating telemetry. Pass `candidate_id` and `attempt` to `CandidateEvidence` along with the persisted patch digest and artifact references. Populate `effective_features` from actual producers. Unavailable evidence remains unavailable in Phase 1 reporting.

Before interpreting genuine results, obtain one complete provenance and validation record per eligible case, verify the plan and output mappings, and reconcile all requests with Phase 1 accounting. Keep genuine, blocked, skipped, and mock observations distinct. The combined fixture tests verify that PR #3 rejects mock evidence when import requires recorded evidence.
