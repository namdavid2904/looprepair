# Repair engine

The repair package supplies a concrete `RepairAdapter`, a deterministic fixture provider, and an OpenAI text transport. One candidate is generated per call from a caller-approved function and a benign behavioral requirement.

Ownership is split. Nam owns location prediction: the two-call predict-then-generate path, predict checkpoints, and the CLI and Settings flags that turn it on. Gaurang owns the base generate and refine path when location prediction is off, the prompt files, refine-time ranking helpers, and the OpenAI provider with its dollar ledger. Batuhan owns analysis and the lab-side ranking wrappers. Aarya owns validation and run-folder artifacts. The control plane (Nam) owns when generate or refine runs and how attempts resume.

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
| Repair responsibilities | Compatible interface only | Initial generation and refinement return the frozen team `Candidate`. Localization metadata comes from the lab. Location prediction and patch selection are owned separately (Nam for prediction, control for attempt policy). |
| Input and output | Intentional deviation | Upstream uses localization and paper-specific prompts. The adapter takes a caller-approved function, a benign regression requirement, and normalized feedback, then parses one JSON function. |
| Snapshot identity against PR #3 | Verified equivalent | The planned snapshot, the local configuration, and the model ID returned by the live probe matched exactly. This check applies to the team’s snapshot identity. |
| Upstream decoding and prompt settings | Unverified | At the pinned commit, `LLMRepair.py` selects the generic `gpt-4o-mini` alias and its Chat Completions calls omit explicit temperature, top-p, seed, and output caps. The published experiment’s effective defaults and snapshot remain unresolved. |
| Candidate and iteration policy | Blocked by another component | Section 4.3 reports five candidates each round for three rounds. This adapter emits one candidate per invocation. Nam’s control plane must supply the round, candidate, selection, and stopping policy. |
| Component boundaries | Compatible interface only | The control, repair, lab, validation, and report contracts compose in synthetic tests. Production execution uses Nam’s control plane and the lab interfaces. |
| Validation assumptions | Compatible interface only | PR #4 emits the planned policy ID `compile-and-all-original-povs`, baseline confirmation, patch digest, and validation reference. The paper also discusses additional fuzz-generated checks. Report that coverage separately and verify real parity before interpreting results. |
| Equivalent experiment conditions | Unverified | Registry digest and platform are available. Both producers must attest benchmark revision, immutable image, model and decoding settings, budgets, resource limits, and validation policy. |
| Ablation | Compatible when flags on | With `location_prediction`, Nam’s path runs predict then generate. With `trace_ranking`, refine ranks before another paid call. Live four-arm Docker campaigns and review packets remain separate campaign work. |
| Orchestration and timing | Compatible interface | Control owns stages, fingerprints, and predict checkpoints. Repair owns the model calls and the ranking gate. Matched upstream wall-clock comparison for RQ4 remains campaign work. |
| Research-relevant generation differences | Intentional deviation | Scoped defensive inputs, explicit caps, strict response parsing, and conservative request accounting. Automatic function extraction is still out of scope. Callers must supply approved `RepairInput`. |

[Published methodology, Sections 3 and 4](https://arxiv.org/html/2512.20203v1#S3) · [Pinned repair module](https://github.com/Fino2020/LoopRepair/blob/d71a9387e2e793b9764c007edd17bdebfb8c3c81/src/looprepair/LLMRepair.py)

### External evidence handoff

PR #3 already imports recorded evidence. Keep any authorized upstream installation outside the team checkout and give the original evidence producer a unique per-case source run ID. Preserve a manifest alongside the source reports with the artifact SHA, immutable image reference, execution platform, benchmark revision, requested and effective settings, model identity, case timing scope, and result artifact references. The importer accepts `upstream-untouched` or `upstream-adapted`. Record the adapter revision for an adapted run and keep the original reports available. Template values and model defaults are insufficient for RQ4 matching. The team adapter does not launch the external artifact. [PR #3 import guide](https://github.com/namdavid2904/looprepair/blob/e565915b30db9e72676885a59e11d2d545d40464/docs/EXPERIMENTS.md#importing-existing-run-evidence)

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

The five compatibility tests run from the merged tree. They use the SQLite budget, simulated provider replies, and the run-scoped artifact interfaces. Four local validation tests use the existing GNU `timeout` prerequisite guard and skip where it is absent, as on macOS. [Validation PR #4](https://github.com/namdavid2904/looprepair/pull/4)

```bash
python -m pytest -ra tests/repair/test_experiment_integration.py
```

## Handoff for the control plane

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

The shared `RepairAdapter` exposes keyword-only `attempt` on both methods. `generate(scenario, analyze)` starts at attempt 1. `refine(scenario, analyze, candidate, validation, guide)` defaults to the candidate’s attempt plus one. Callers scheduling candidate rounds or recovery can pass the checkpointed attempt explicitly. When refining a selected earlier candidate, the explicit attempt must be greater than that candidate’s attempt. The control plane owns the monotonically increasing candidate attempt, round membership, checkpointing, and stopping conditions. Provider retries stay within the same operation. A new candidate attempt uses a new operation ID.

### Trace ranking and location prediction

Refinement requires a `GuideSignals` argument, as in the PR #9 orchestrator. Offline callers can pass `GuideSignals()` when there is no ranking evidence. The current prompt uses normalized validation feedback.

When `trace_ranking=True`, refine ranks the previous candidate against `analyze.metadata["guide_baseline"]` before paying for another LLM call. Ranking helpers live under repair. Gaurang owns that refine-time gate. The lab exposes a thin wrapper that builds `GuideSignals` and calls the same helpers.

When `location_prediction=True`, generate and refine follow Nam’s paper-shaped two-step path. LLM #1 predicts a patch-hunk sequence and the control plane checkpoints it as `location_predict_attempt_N.json`. LLM #2 then emits `patched_function` using that sequence. Hunks come from `AnalyzeResult.metadata["vulnerable_locations"]`, which the lab fills from CrashRepair `localization.json`, or from offline `RepairInput.vulnerable_hunks` in tests. `--no-resume` clears predict checkpoints together with the LLM ledger. `report.llm_calls` still counts one orchestrator attempt row per generate or refine. Dollar accounting uses distinct `{op}-locpred` and `{op}-patch` operation IDs. When both feature flags are off, the adapter attests `location_prediction: false` and leaves ranking attestation as before.

### Failure and reconciliation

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

Each request requires a reservation against the complete context-window bound plus the configured maximum output. Every confirmed rate-limit retry gets a separate reservation. Quota, credential, and model errors close the logical operation. Settle known rejected requests using validated provider token usage if present. Exact status and code pairs that establish pre-admission rejection settle at zero when usage is absent. An otherwise confirmed rejection without usage keeps the conservative reservation estimate. Invalid usage data or unknown outcomes stay pending. An ambiguous response, timeout, or model mismatch holds the reservation and prevents further funded requests through that ledger until reconciliation. The provider never bypasses reservations for automatic HTTP or SDK retries. Use one ledger for the funded phase and reconcile held requests before attempting new ones. Usage and price estimates remain subject to provider billing.

If the ledger returns incompatible caps before dispatch, the provider settles the reservation as failed with zero tokens and reports `CONFIGURATION`. The ledger keeps the failed attempt record and releases the budget hold. A failed settlement reports `BUDGET_UNRESOLVED` and preserves the hold for reconciliation.

Standalone tests use an in-tree ledger double to check this lifecycle, including whether a subsequent authorized operation can proceed. Integration tests use PR #3’s real ledger with simulated HTTP responses to verify retries, deduplication, and unresolved charges.

### Live connectivity receipt

On December 13, 2026, `OpenAIProvider.check_model_access()` authenticated successfully using the read-only model metadata endpoint. One benign completion then returned the exact configured snapshot and the expected `OK`. The probe used temperature 0, top-p 1.0, eight maximum output tokens, a 15-second socket timeout, and zero retries. No benchmark or repair content was sent. [Model metadata endpoint](https://developers.openai.com/api/reference/resources/models/methods/retrieve)

The single-request reservation was $0.019205 within the authorized $0.25 suballocation. OpenAI reported 23 input tokens and one output token. At the verified rate, the estimate was $0.00000405 before rounding. The PR #3 ledger recorded $0.000005 with zero outstanding reservations. Count that amount against the $2.00 Phase 1 allowance. The receipt is in the ignored `runs/provider-connectivity/phase1-connectivity.sqlite3` ledger. Provider billing remains the source for the exact charge. The probe is connectivity evidence only.

## Experiment integration

The merged orchestrator accepts typed guide signals. DockerLab (PR #8) provides a concrete producer that the CLI selects with `--lab docker`. PR #4 supplies the run-scoped validation and artifact interfaces. PR #3 supplies v2 evidence import and campaign reporting. Trace ranking at refine and location prediction (CLI `--location-prediction` and `--trace-ranking`) are implemented in `RepairEngine`. Nam owns the location-prediction path and its checkpoints. Automatic function extraction remains out of scope. [Orchestrator PR #9](https://github.com/namdavid2904/looprepair/pull/9) · [Validation PR #4](https://github.com/namdavid2904/looprepair/pull/4) · [Experiment PR #3](https://github.com/namdavid2904/looprepair/pull/3)

| Experiment | Ready now | Dependency before genuine execution or interpretation |
| --- | --- | --- |
| 1. Smoke | Experiment plan, Table 2 comparison, candidate, and usage interfaces | Nam wires the lifecycle and checkpointing. Batuhan and Aarya supply approved analysis and validation evidence for the fixed cases. Confirm the pinned upstream reference conditions before interpreting agreements. |
| 2. Plausibility | Cohort selection, report importer, stable IDs, and accounting | Nam and Batuhan supply the round and selection policy. Batuhan and Aarya confirm baselines and validation coverage for the cohort. |
| 3. Correctness | Review packet and artifact schemas, digest and source range verified with fixtures | Nam forwards PR #4’s `patch`, `patch_sha256`, and `validation` references. Reviewers need genuine candidates, verified developer fixes, and independent verdicts. |
| 4. Ablation | Four planned arms. Location prediction and refine-time ranking attest effective flags when enabled. | Live four-arm Docker runs and review packets remain campaign work. Nam enforces otherwise identical conditions via `config_fingerprint`. |
| 5. Runners | Planned paired metrics, model usage, and an immutable upstream image reference | Nam records comparable setup, case timing, and checkpoint outcomes. Both producers must attest to matching conditions and disclose their runner provenance before paired inference. |

For experiment import, map `Candidate.metadata["usage"]` fields `actual_model`, `input_tokens`, `output_tokens`, `retries`, and `estimated_cost_microdollars` to the observation’s `Usage` object after aggregating attempts. Keep provider request counts and unresolved reservations in the originating telemetry. The orchestrator’s `RunReport.llm_calls` counts generate and refine invocations and can differ from the provider request count, which includes retries. Pass `candidate_id` and `attempt` to `CandidateEvidence` along with the persisted patch digest and artifact references. Populate `effective_features` from actual producers. Unavailable evidence remains unavailable in Phase 1 reporting.

Before interpreting genuine results, obtain one complete provenance and validation record per eligible case, verify the plan and output mappings, and reconcile all requests with Phase 1 accounting. Keep genuine, blocked, skipped, and mock observations distinct. The combined fixture tests verify that PR #3 rejects mock evidence when import requires recorded evidence.
