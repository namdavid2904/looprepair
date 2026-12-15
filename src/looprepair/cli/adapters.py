"""Named lab/repair adapter registry for the CLI.

``fake`` stays registered for CI-safe smoke (no Docker / LLM). Production
repair backends from the merged repair engine are also registered:

- ``mock`` — ``RepairEngine`` + ``MockProvider``; approved input from ``--repair-input``
  (defaults to ``bug_json``)
- ``openai`` — ``RepairEngine`` + ``OpenAIProvider`` + experiment ``Budget`` ledger

Labs:

- ``fake`` — in-process ``FakeLab`` (CI-safe, no Docker)
- ``docker`` — ``DockerLab`` + ``ValidationEngine`` over ``DockerRunner`` against the
  running LoopRepair container. ``Scenario.bug_json`` is a CONTAINER path for this lab;
  mock/openai repair then reads its approved function from a host ``--repair-input``.

Unknown names raise ``ConfigError``; never silently fall back to ``fake``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path

from pydantic import ValidationError

from looprepair.control.config import Settings
from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab, FakeRepair
from looprepair.lab.base import LabAdapter
from looprepair.lab.docker_lab import DockerLab
from looprepair.platform.experiment_budget import (
    PHASE1_LIMIT_MICRODOLLARS,
    Budget,
    Rates,
)
from looprepair.platform.experiments import ModelSettings
from looprepair.repair.base import RepairAdapter
from looprepair.repair.engine import EngineSettings, Features, RepairEngine, RepairInput
from looprepair.repair.openai_provider import OpenAIProvider, OpenAISettings
from looprepair.repair.provider import MODEL_SNAPSHOT, MockProvider, RepairError
from looprepair.validation import DockerRunner, ValidationEngine

DEFAULT_CONTAINER = "LoopRepair"

# Labs whose Scenario.bug_json lives inside the container, not on the host.
CONTAINER_PATH_LABS = frozenset({"docker"})


@dataclass(frozen=True)
class LabBuildContext:
    """Inputs required to construct a lab adapter for one control-plane process."""

    settings: Settings
    container: str = DEFAULT_CONTAINER


LabFactory = Callable[[LabBuildContext], LabAdapter]


def normalize_lab_name(name: str) -> str:
    return name.strip().lower()


def lab_reads_container_paths(lab_name: str) -> bool:
    """True when ``--bug-json`` is a path inside the lab container."""
    return normalize_lab_name(lab_name) in CONTAINER_PATH_LABS


@dataclass(frozen=True)
class RepairBuildContext:
    """Per-scenario inputs required to construct a real repair adapter."""

    settings: Settings
    project: str
    vul_id: str
    bug_json: Path
    ledger_path: Path | None = None
    lab_name: str = "fake"
    allow_fake_lab: bool = False
    repair_input: Path | None = None

    @property
    def repair_input_path(self) -> Path:
        """Host file holding the approved function (defaults to ``bug_json``)."""
        return self.repair_input if self.repair_input is not None else self.bug_json


RepairFactory = Callable[[RepairBuildContext], RepairAdapter]

# Phase-1 Standard rates attested in docs/REPAIR_ENGINE.md (2026-12-13 probe).
_PHASE1_RATES = Rates(
    provider="openai",
    model=MODEL_SNAPSHOT,
    input_per_million=Decimal("0.15"),
    output_per_million=Decimal("0.60"),
    verified_on=date(2026, 12, 13),
    valid_through=date(2027, 1, 14),
    source="https://developers.openai.com/api/docs/pricing",
)

_BACKEND_MODEL_NAMES = {
    "fake": "fake",
    "mock": "mock",
    "openai": MODEL_SNAPSHOT,
}


def normalize_repair_name(name: str) -> str:
    return name.strip().lower()


def resolve_model_name(repair_name: str, requested: str | None) -> str:
    """Force report identity to match the selected repair backend."""
    key = normalize_repair_name(repair_name)
    if key not in _BACKEND_MODEL_NAMES:
        known = ", ".join(sorted(_BACKEND_MODEL_NAMES))
        raise ConfigError(f"unknown repair adapter {repair_name!r}; known: {known}")
    expected = _BACKEND_MODEL_NAMES[key]
    if requested is not None and requested != expected:
        raise ConfigError(
            f"--model-name {requested!r} is incompatible with --repair {key!r}; "
            f"expected {expected!r}"
        )
    return expected


def _load_bug_document(bug_json: Path) -> dict:
    if not bug_json.is_file():
        raise ConfigError(f"bug_json not found: {bug_json}")
    try:
        payload = json.loads(bug_json.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"bug_json is not valid UTF-8 JSON: {bug_json}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read bug_json {bug_json}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ConfigError(f"bug_json must be a JSON object: {bug_json}")
    return payload


def load_repair_input(bug_json: Path) -> RepairInput:
    """Load approved function text from bug_json (top-level or repair_input)."""
    payload = _load_bug_document(bug_json)
    raw = payload.get("repair_input", payload)
    if not isinstance(raw, dict):
        raise ConfigError(f"repair_input must be an object in {bug_json}")
    try:
        return RepairInput.model_validate(
            {
                key: raw[key]
                for key in ("source", "expected_behavior", "first_line", "source_file")
                if key in raw
            }
        )
    except ValidationError as exc:
        raise ConfigError(f"invalid repair input in {bug_json}: {exc}") from exc


def _approved_lookup(
    bug_json: Path, project: str, vul_id: str
) -> Callable[[str, str], RepairInput | None]:
    approved = load_repair_input(bug_json)

    def lookup(p: str, case_id: str) -> RepairInput | None:
        if (p, case_id) != (project, vul_id):
            return None
        return approved

    return lookup


def _mock_response_from_bug(bug_json: Path) -> str:
    payload = _load_bug_document(bug_json)
    if isinstance(payload.get("mock_response"), str) and payload["mock_response"].strip():
        return payload["mock_response"]
    patched = payload.get("patched_function")
    if isinstance(patched, str) and patched.strip():
        return json.dumps({"patched_function": patched}, ensure_ascii=True)
    raise ConfigError(
        f"mock repair requires mock_response or patched_function in {bug_json}"
    )


def _require_pairing(ctx: RepairBuildContext, repair_key: str) -> None:
    lab = normalize_lab_name(ctx.lab_name)
    if repair_key != "fake" and lab_reads_container_paths(lab) and ctx.repair_input is None:
        raise ConfigError(
            f"--lab {lab} reads --bug-json inside the container; pass --repair-input "
            f"with a host file holding the approved function for --repair {repair_key}"
        )
    if repair_key == "openai" and lab == "fake" and not ctx.allow_fake_lab:
        raise ConfigError(
            "openai repair with --lab fake stamps ACCEPT without real validation; "
            "pass --allow-fake-lab to override for offline dry-runs"
        )
    if ctx.ledger_path is not None and repair_key != "openai":
        raise ConfigError(f"--ledger is only valid with --repair openai (got {repair_key!r})")


def _build_fake(ctx: RepairBuildContext) -> RepairAdapter:
    _require_pairing(ctx, "fake")
    return FakeRepair()


def _engine_settings(ctx: RepairBuildContext) -> EngineSettings:
    return EngineSettings(
        max_attempts=ctx.settings.max_attempts,
        features=Features(
            location_prediction=ctx.settings.location_prediction,
            trace_ranking=ctx.settings.trace_ranking,
        ),
    )


def _build_mock(ctx: RepairBuildContext) -> RepairAdapter:
    _require_pairing(ctx, "mock")
    return RepairEngine(
        _engine_settings(ctx),
        MockProvider(_mock_response_from_bug(ctx.repair_input_path)),
        _approved_lookup(ctx.repair_input_path, ctx.project, ctx.vul_id),
    )


def _build_openai(ctx: RepairBuildContext) -> RepairAdapter:
    _require_pairing(ctx, "openai")
    if ctx.ledger_path is None:
        raise ConfigError("openai repair requires --ledger (SQLite budget path)")
    today = date.today()
    if not (_PHASE1_RATES.verified_on <= today <= _PHASE1_RATES.valid_through):
        raise ConfigError(
            f"openai Phase-1 rates are not valid for {today.isoformat()} "
            f"(window {_PHASE1_RATES.verified_on}..{_PHASE1_RATES.valid_through})"
        )
    openai_settings = OpenAISettings()
    model_settings = ModelSettings(
        provider=openai_settings.provider,
        model=openai_settings.model,
        temperature=openai_settings.temperature,
        top_p=openai_settings.top_p,
        max_output_tokens=openai_settings.max_output_tokens,
        request_timeout_seconds=openai_settings.request_timeout_seconds,
        max_retries=openai_settings.max_retries,
    )
    try:
        ctx.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger = Budget(
            ctx.ledger_path,
            model_settings,
            _PHASE1_RATES,
            PHASE1_LIMIT_MICRODOLLARS,
        )
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise ConfigError(f"budget ledger rejected: {exc}") from exc
    try:
        provider = OpenAIProvider(openai_settings, ledger)
    except RepairError as exc:
        raise ConfigError(
            f"openai provider unavailable: {exc.category.name}"
        ) from exc
    # Ensure approved input + path exist before any paid dispatch.
    lookup = _approved_lookup(ctx.repair_input_path, ctx.project, ctx.vul_id)
    return RepairEngine(
        _engine_settings(ctx),
        provider,
        lookup,
    )


def _build_fake_lab(ctx: LabBuildContext) -> LabAdapter:
    return FakeLab()


def _build_docker_lab(ctx: LabBuildContext) -> LabAdapter:
    """DockerLab with PR #4 validation sharing one runner and the run's artifact root.

    Constructing it does not touch Docker; the first rebuild/analyze/validate does.
    """
    container = ctx.container.strip()
    if not container:
        raise ConfigError("--container must name the running LoopRepair container")
    runner = DockerRunner(container=container)
    validator = ValidationEngine(
        runner,
        runs_root=str(ctx.settings.runs_dir),
        config_fingerprint=ctx.settings.config_fingerprint(),
    )
    return DockerLab(runner, validator=validator)


KNOWN_LABS: dict[str, LabFactory] = {
    "fake": _build_fake_lab,
    "docker": _build_docker_lab,
}
KNOWN_REPAIRS: dict[str, RepairFactory] = {
    "fake": _build_fake,
    "mock": _build_mock,
    "openai": _build_openai,
}


def resolve_lab_factory(name: str) -> LabFactory:
    """Resolve a lab selection without constructing an adapter."""
    key = normalize_lab_name(name)
    factory = KNOWN_LABS.get(key)
    if factory is None:
        known = ", ".join(sorted(KNOWN_LABS)) or "(none)"
        raise ConfigError(f"unknown lab adapter {name!r}; known: {known}")
    return factory


def resolve_lab(name: str, ctx: LabBuildContext | None = None) -> LabAdapter:
    factory = resolve_lab_factory(name)
    if ctx is None:
        if normalize_lab_name(name) == "fake":
            return FakeLab()
        raise ConfigError(f"lab adapter {name!r} requires build context (settings)")
    return factory(ctx)


def resolve_repair(name: str, ctx: RepairBuildContext | None = None) -> RepairAdapter:
    key = normalize_repair_name(name)
    factory = KNOWN_REPAIRS.get(key)
    if factory is None:
        known = ", ".join(sorted(KNOWN_REPAIRS)) or "(none)"
        raise ConfigError(f"unknown repair adapter {name!r}; known: {known}")
    if ctx is None:
        if key == "fake":
            return FakeRepair()
        raise ConfigError(f"repair adapter {name!r} requires scenario build context")
    return factory(ctx)


def preflight_repair(name: str, ctx: RepairBuildContext) -> None:
    """Validate repair construction inputs without leaking partial batch runs."""
    key = normalize_repair_name(name)
    if key not in KNOWN_REPAIRS:
        resolve_repair(name, ctx)
        return
    _require_pairing(ctx, key)
    if key == "fake":
        return
    load_repair_input(ctx.repair_input_path)
    if key == "mock":
        _mock_response_from_bug(ctx.repair_input_path)
        return
    if ctx.ledger_path is None:
        raise ConfigError("openai repair requires --ledger (SQLite budget path)")
    today = date.today()
    if not (_PHASE1_RATES.verified_on <= today <= _PHASE1_RATES.valid_through):
        raise ConfigError(
            f"openai Phase-1 rates are not valid for {today.isoformat()} "
            f"(window {_PHASE1_RATES.verified_on}..{_PHASE1_RATES.valid_through})"
        )
