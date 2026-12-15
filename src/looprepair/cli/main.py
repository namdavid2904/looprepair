"""Typer CLI entrypoint: smoke-status, repair, batch."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from looprepair.cli.adapters import (
    KNOWN_REPAIRS,
    RepairBuildContext,
    resolve_lab,
    resolve_repair,
)
from looprepair.cli.batch import BatchRow, assign_row_isolation, load_batch_rows
from looprepair.contracts.models import RunReport, Scenario, ValidateOutcome
from looprepair.control.artifacts import ArtifactStore, compute_source_hash
from looprepair.control.config import Settings
from looprepair.control.errors import ConfigError
from looprepair.control.orchestrator import Orchestrator

app = typer.Typer(add_completion=False, no_args_is_help=True)


@app.callback()
def _root() -> None:
    """LoopRepair control plane."""


def _mint_run_id() -> str:
    return f"run-{uuid.uuid4().hex[:12]}"


def _resolve_source_hash(
    source_hash: str | None, source_paths: list[Path]
) -> str | None:
    if source_hash:
        return source_hash
    if source_paths:
        return compute_source_hash(source_paths)
    return None


def _build_settings(
    *,
    runs_dir: Path | None,
    model_name: str | None,
    experiment_id: str | None,
    max_attempts: int | None,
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
    try:
        return Settings(**settings_kwargs)
    except ValidationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc


def _echo_report(report: RunReport) -> None:
    llm = (
        str(report.llm_calls)
        if "llm_calls" in report.model_fields_set
        else "unmeasured"
    )
    typer.echo(
        f"run_id={report.run_id} final_outcome={report.final_outcome} "
        f"plausible={report.plausible} llm_calls={llm}"
    )


def _run_scenario(
    lab_adapter: object,
    repair_adapter: object,
    settings: Settings,
    *,
    project: str,
    vul_id: str,
    bug_json: Path,
    work_dir: Path,
    run_id: str,
    resume: bool | None,
    source_hash: str | None,
    source_paths: list[Path],
) -> RunReport:
    work_dir.mkdir(parents=True, exist_ok=True)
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

    orch = Orchestrator(
        lab_adapter,
        repair_adapter,
        ArtifactStore(settings.runs_dir),
        settings,
    )
    return orch.run(
        scenario,
        source_hash=_resolve_source_hash(source_hash, source_paths),
        resume=resume,
    )


def _prepare_batch_rows(rows: list[BatchRow], batch_root: Path) -> list[BatchRow]:
    """Isolate and validate every row before any orchestrator run."""
    prepared: list[BatchRow] = []
    seen_run_ids: set[str] = set()
    seen_work_dirs: set[Path] = set()
    for index, row in enumerate(rows):
        isolated = assign_row_isolation(row, batch_root, index)
        if isolated.run_id is None or isolated.work_dir is None:
            typer.echo(
                "batch row missing run_id or work_dir after isolation",
                err=True,
            )
            raise typer.Exit(code=2)
        if not isolated.bug_json.is_file():
            typer.echo(f"bug_json not found: {isolated.bug_json}", err=True)
            raise typer.Exit(code=2)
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
        prepared.append(isolated)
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
) -> None:
    """Run one scenario through the control-plane orchestrator."""
    if source_path is None:
        source_path = []
    settings = _build_settings(
        runs_dir=runs_dir,
        model_name=model_name,
        experiment_id=experiment_id,
        max_attempts=max_attempts,
    )
    try:
        lab_adapter = resolve_lab(lab)
        repair_adapter = resolve_repair(
            repair_name,
            RepairBuildContext(
                settings=settings,
                project=project,
                vul_id=vul_id,
                bug_json=bug_json,
                ledger_path=ledger,
            ),
        )
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    report = _run_scenario(
        lab_adapter,
        repair_adapter,
        settings,
        project=project,
        vul_id=vul_id,
        bug_json=bug_json,
        work_dir=work_dir,
        run_id=run_id or _mint_run_id(),
        resume=resume,
        source_hash=source_hash,
        source_paths=source_path,
    )
    _echo_report(report)


@app.command("batch")
def batch_cmd(
    input_path: Annotated[
        Path, typer.Option("--input", exists=True, dir_okay=False)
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
) -> None:
    """Run scenarios from a JSONL batch file sequentially."""
    if source_path is None:
        source_path = []
    try:
        resolve_lab(lab)
        if repair_name.strip().lower() not in KNOWN_REPAIRS:
            resolve_repair(repair_name)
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
        model_name=model_name,
        experiment_id=experiment_id,
        max_attempts=max_attempts,
    )

    batch_root.mkdir(parents=True, exist_ok=True)
    prepared = _prepare_batch_rows(rows, batch_root)

    for isolated in prepared:
        row_hash = isolated.source_hash if isolated.source_hash else source_hash
        row_paths = isolated.source_paths if isolated.source_paths else source_path
        try:
            repair_adapter = resolve_repair(
                repair_name,
                RepairBuildContext(
                    settings=settings,
                    project=isolated.project,
                    vul_id=isolated.vul_id,
                    bug_json=isolated.bug_json,
                    ledger_path=ledger,
                ),
            )
        except ConfigError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=2) from exc
        # Fresh adapters per row so mutable fake/stateful backends cannot leak.
        report = _run_scenario(
            resolve_lab(lab),
            repair_adapter,
            settings,
            project=isolated.project,
            vul_id=isolated.vul_id,
            bug_json=isolated.bug_json,
            work_dir=isolated.work_dir,
            run_id=isolated.run_id or _mint_run_id(),
            resume=resume,
            source_hash=row_hash,
            source_paths=row_paths,
        )
        _echo_report(report)


@app.command("smoke-status")
def smoke_status() -> None:
    """CI-safe orchestrator smoke using fake lab/repair adapters."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        settings = Settings(
            runs_dir=root / "runs",
            model_name="fake-model",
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
        if report.errors or report.final_outcome != ValidateOutcome.ACCEPT:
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
