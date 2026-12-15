"""Typer CLI entrypoint: smoke-status, repair, batch.

Exit codes:
- 0 — success (and for repair/batch: no infrastructure ERROR outcomes)
- 1 — smoke failure, or repair/batch completed with one or more ERROR reports
- 2 — config / input validation failure before or between runs
Lab outcomes such as still_crashes / timeout / compile_fail are not exit 1.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from looprepair.cli.adapters import (
    KNOWN_REPAIRS,
    RepairBuildContext,
    preflight_repair,
    resolve_lab,
    resolve_lab_factory,
    resolve_model_name,
    resolve_repair,
)
from looprepair.cli.batch import (
    BatchRow,
    assign_row_isolation,
    deterministic_run_id,
    load_batch_rows,
)
from looprepair.contracts.ids import assert_artifact_id
from looprepair.contracts.models import RunReport, Scenario, ValidateOutcome
from looprepair.control.artifacts import ArtifactStore, compute_source_hash
from looprepair.control.config import Settings
from looprepair.control.errors import ArtifactError, ConfigError
from looprepair.control.orchestrator import Orchestrator
from looprepair.lab.base import LabAdapter
from looprepair.repair.base import RepairAdapter

app = typer.Typer(add_completion=False, no_args_is_help=True)


@app.callback()
def _root() -> None:
    """LoopRepair control plane."""


def _resolve_source_hash(
    source_hash: str | None, source_paths: list[Path]
) -> str | None:
    if source_hash:
        return source_hash
    if source_paths:
        try:
            return compute_source_hash(source_paths)
        except OSError as exc:
            raise ConfigError(f"cannot read source path: {exc}") from exc
    return None


def _build_settings(
    *,
    runs_dir: Path | None = None,
    model_name: str | None = None,
    experiment_id: str | None = None,
    max_attempts: int | None = None,
    resume_by_default: bool | None = None,
) -> Settings:
    settings_kwargs: dict = {}
    if runs_dir is not None:
        settings_kwargs["runs_dir"] = runs_dir
    if model_name is not None:
        settings_kwargs["model_name"] = model_name
    if experiment_id is not None:
        settings_kwargs["experiment_id"] = experiment_id
    if max_attempts is not None:
        settings_kwargs["max_attempts"] = max_attempts
    if resume_by_default is not None:
        settings_kwargs["resume_by_default"] = resume_by_default
    try:
        return Settings(**settings_kwargs)
    except ValidationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc


def _echo_report(report: RunReport, *, lab: str) -> None:
    llm = (
        str(report.llm_calls)
        if "llm_calls" in report.model_fields_set
        else "unmeasured"
    )
    validation = " validation=synthetic" if lab.strip().lower() == "fake" else ""
    typer.echo(
        f"run_id={report.run_id} final_outcome={report.final_outcome} "
        f"plausible={report.plausible} llm_calls={llm}{validation}"
    )
    for err in report.errors:
        typer.echo(f"error: {err}", err=True)


def _report_failed(report: RunReport) -> bool:
    return bool(report.errors) or report.final_outcome == ValidateOutcome.ERROR


def _run_scenario(
    lab_adapter: LabAdapter,
    repair_adapter: RepairAdapter,
    settings: Settings,
    *,
    project: str,
    vul_id: str,
    bug_json: Path,
    work_dir: Path,
    run_id: str,
    resume: bool | None,
    source_hash: str | None,
) -> RunReport:
    try:
        scenario = Scenario(
            project=project,
            vul_id=vul_id,
            run_id=run_id,
            bug_json=bug_json,
            work_dir=work_dir,
        )
    except ValidationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    try:
        scenario.work_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        typer.echo(f"cannot create work_dir {scenario.work_dir}: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(f"starting run_id={scenario.run_id}", err=True)
    orch = Orchestrator(
        lab_adapter,
        repair_adapter,
        ArtifactStore(settings.runs_dir),
        settings,
    )
    try:
        return orch.run(scenario, source_hash=source_hash, resume=resume)
    except (ArtifactError, OSError) as exc:
        typer.echo(f"run_id={scenario.run_id} infrastructure error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def _repair_context(
    *,
    settings: Settings,
    project: str,
    vul_id: str,
    bug_json: Path,
    ledger: Path | None,
    lab: str,
    allow_fake_lab: bool,
) -> RepairBuildContext:
    return RepairBuildContext(
        settings=settings,
        project=project,
        vul_id=vul_id,
        bug_json=bug_json,
        ledger_path=ledger,
        lab_name=lab,
        allow_fake_lab=allow_fake_lab,
    )


def _prepare_batch_rows(
    rows: list[BatchRow],
    batch_root: Path,
    *,
    settings: Settings,
    repair_name: str,
    lab: str,
    ledger: Path | None,
    allow_fake_lab: bool,
    source_hash: str | None,
    source_paths: list[Path],
) -> list[BatchRow]:
    """Isolate and validate every row before any orchestrator run."""
    prepared: list[BatchRow] = []
    seen_run_ids: set[str] = set()
    seen_work_dirs: set[Path] = set()
    fingerprint = settings.config_fingerprint()
    for index, row in enumerate(rows):
        try:
            assert_artifact_id(row.project, field_name="project")
            assert_artifact_id(row.vul_id, field_name="vul_id")
            if row.run_id is not None:
                assert_artifact_id(row.run_id, field_name="run_id")
        except ValueError as exc:
            typer.echo(f"batch row {index}: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        isolated = assign_row_isolation(
            row, batch_root, index, fingerprint=fingerprint
        )
        if isolated.run_id is None or isolated.work_dir is None:
            typer.echo(
                "batch row missing run_id or work_dir after isolation",
                err=True,
            )
            raise typer.Exit(code=2)
        try:
            assert_artifact_id(isolated.run_id, field_name="run_id")
        except ValueError as exc:
            typer.echo(f"batch row {index}: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        if not isolated.bug_json.is_file():
            typer.echo(f"bug_json not found: {isolated.bug_json}", err=True)
            raise typer.Exit(code=2)
        try:
            Scenario(
                project=isolated.project,
                vul_id=isolated.vul_id,
                run_id=isolated.run_id,
                bug_json=isolated.bug_json,
                work_dir=isolated.work_dir,
            )
            preflight_repair(
                repair_name,
                _repair_context(
                    settings=settings,
                    project=isolated.project,
                    vul_id=isolated.vul_id,
                    bug_json=isolated.bug_json,
                    ledger=ledger,
                    lab=lab,
                    allow_fake_lab=allow_fake_lab,
                ),
            )
            resolved_hash = _resolve_source_hash(
                isolated.source_hash or source_hash, isolated.source_paths or source_paths
            )
        except (ValidationError, ConfigError) as exc:
            typer.echo(f"batch row {index}: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        work_key = isolated.work_dir.resolve()
        if isolated.run_id in seen_run_ids:
            typer.echo(
                f"duplicate run_id in batch: {isolated.run_id}",
                err=True,
            )
            raise typer.Exit(code=2)
        if work_key in seen_work_dirs:
            typer.echo(
                f"duplicate work_dir in batch: {isolated.work_dir}",
                err=True,
            )
            raise typer.Exit(code=2)
        seen_run_ids.add(isolated.run_id)
        seen_work_dirs.add(work_key)
        prepared.append(isolated.model_copy(update={"source_hash": resolved_hash}))
    return prepared


@app.command("repair")
def repair_cmd(
    project: Annotated[str, typer.Option("--project")],
    vul_id: Annotated[str, typer.Option("--vul-id")],
    bug_json: Annotated[
        Path, typer.Option("--bug-json", exists=True, dir_okay=False)
    ],
    work_dir: Annotated[Path, typer.Option("--work-dir")],
    runs_dir: Annotated[Path | None, typer.Option("--runs-dir")] = None,
    run_id: Annotated[str | None, typer.Option("--run-id")] = None,
    resume: Annotated[
        bool | None, typer.Option("--resume/--no-resume")
    ] = None,
    source_hash: Annotated[str | None, typer.Option("--source-hash")] = None,
    source_path: Annotated[
        list[Path] | None, typer.Option("--source-path")
    ] = None,
    lab: Annotated[str, typer.Option("--lab")] = "fake",
    repair_name: Annotated[str, typer.Option("--repair")] = "fake",
    model_name: Annotated[str | None, typer.Option("--model-name")] = None,
    experiment_id: Annotated[str | None, typer.Option("--experiment-id")] = None,
    max_attempts: Annotated[int | None, typer.Option("--max-attempts")] = None,
    ledger: Annotated[Path | None, typer.Option("--ledger")] = None,
    allow_fake_lab: Annotated[bool, typer.Option("--allow-fake-lab")] = False,
) -> None:
    """Run one scenario through the control-plane orchestrator."""
    if source_path is None:
        source_path = []
    try:
        resolved_model = resolve_model_name(repair_name, model_name)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    settings = _build_settings(
        runs_dir=runs_dir,
        model_name=resolved_model,
        experiment_id=experiment_id,
        max_attempts=max_attempts,
    )
    ctx = _repair_context(
        settings=settings,
        project=project,
        vul_id=vul_id,
        bug_json=bug_json,
        ledger=ledger,
        lab=lab,
        allow_fake_lab=allow_fake_lab,
    )
    try:
        resolved_hash = _resolve_source_hash(source_hash, source_path)
        lab_adapter = resolve_lab(lab)
        repair_adapter = resolve_repair(repair_name, ctx)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    resolved_run_id = run_id or deterministic_run_id(
        project=project,
        vul_id=vul_id,
        fingerprint=settings.config_fingerprint(),
        salt=str(bug_json.resolve()),
    )
    report = _run_scenario(
        lab_adapter,
        repair_adapter,
        settings,
        project=project,
        vul_id=vul_id,
        bug_json=bug_json,
        work_dir=work_dir,
        run_id=resolved_run_id,
        resume=resume,
        source_hash=resolved_hash,
    )
    _echo_report(report, lab=lab)
    if _report_failed(report):
        raise typer.Exit(code=1)


@app.command("batch")
def batch_cmd(
    input_path: Annotated[
        Path, typer.Option("--input", exists=True, dir_okay=False, readable=False)
    ],
    batch_root: Annotated[Path, typer.Option("--batch-root")],
    runs_dir: Annotated[Path | None, typer.Option("--runs-dir")] = None,
    resume: Annotated[
        bool | None, typer.Option("--resume/--no-resume")
    ] = None,
    source_hash: Annotated[str | None, typer.Option("--source-hash")] = None,
    source_path: Annotated[
        list[Path] | None, typer.Option("--source-path")
    ] = None,
    lab: Annotated[str, typer.Option("--lab")] = "fake",
    repair_name: Annotated[str, typer.Option("--repair")] = "fake",
    model_name: Annotated[str | None, typer.Option("--model-name")] = None,
    experiment_id: Annotated[str | None, typer.Option("--experiment-id")] = None,
    max_attempts: Annotated[int | None, typer.Option("--max-attempts")] = None,
    ledger: Annotated[Path | None, typer.Option("--ledger")] = None,
    allow_fake_lab: Annotated[bool, typer.Option("--allow-fake-lab")] = False,
) -> None:
    """Run scenarios from a JSONL batch file sequentially."""
    if source_path is None:
        source_path = []
    try:
        lab_factory = resolve_lab_factory(lab)
        if repair_name.strip().lower() not in KNOWN_REPAIRS:
            resolve_repair(repair_name)
        resolved_model = resolve_model_name(repair_name, model_name)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    try:
        rows = load_batch_rows(input_path)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    settings = _build_settings(
        runs_dir=runs_dir,
        model_name=resolved_model,
        experiment_id=experiment_id,
        max_attempts=max_attempts,
    )

    prepared = _prepare_batch_rows(
        rows,
        batch_root,
        settings=settings,
        repair_name=repair_name,
        lab=lab,
        ledger=ledger,
        allow_fake_lab=allow_fake_lab,
        source_hash=source_hash,
        source_paths=source_path,
    )
    try:
        batch_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        typer.echo(f"cannot create batch-root {batch_root}: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    ok = 0
    errored = 0
    for isolated in prepared:
        try:
            lab_adapter = lab_factory()
            repair_adapter = resolve_repair(
                repair_name,
                _repair_context(
                    settings=settings,
                    project=isolated.project,
                    vul_id=isolated.vul_id,
                    bug_json=isolated.bug_json,
                    ledger=ledger,
                    lab=lab,
                    allow_fake_lab=allow_fake_lab,
                ),
            )
        except ConfigError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=2) from exc
        # Fresh adapters per row so mutable fake/stateful backends cannot leak.
        report = _run_scenario(
            lab_adapter,
            repair_adapter,
            settings,
            project=isolated.project,
            vul_id=isolated.vul_id,
            bug_json=isolated.bug_json,
            work_dir=isolated.work_dir,  # type: ignore[arg-type]
            run_id=isolated.run_id or deterministic_run_id(
                project=isolated.project,
                vul_id=isolated.vul_id,
                fingerprint=settings.config_fingerprint(),
                salt=str(isolated.bug_json.resolve()),
            ),
            resume=resume,
            source_hash=isolated.source_hash,
        )
        _echo_report(report, lab=lab)
        if _report_failed(report):
            errored += 1
        else:
            ok += 1
    typer.echo(f"batch summary: ok={ok} error={errored}")
    if errored:
        raise typer.Exit(code=1)


@app.command("smoke-status")
def smoke_status() -> None:
    """CI-safe orchestrator smoke using fake lab/repair adapters."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        settings = _build_settings(
            runs_dir=root / "runs",
            model_name="fake",
            experiment_id="smoke",
            resume_by_default=False,
        )
        bug = root / "bug.json"
        bug.write_text("{}", encoding="utf-8")
        work = root / "work"
        work.mkdir()
        scenario = Scenario(
            project="smoke",
            vul_id="CVE-0000-0000",
            run_id="smoke-1",
            bug_json=bug,
            work_dir=work,
        )
        orch = Orchestrator(
            resolve_lab("fake"),
            resolve_repair("fake"),
            ArtifactStore(settings.runs_dir),
            settings,
        )
        report = orch.run(scenario, source_hash="smoke", resume=False)
        if _report_failed(report) or report.final_outcome != ValidateOutcome.ACCEPT:
            typer.echo(
                f"smoke-status failed: outcome={report.final_outcome} "
                f"errors={report.errors}",
                err=True,
            )
            raise typer.Exit(code=1)
        typer.echo("ok")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
