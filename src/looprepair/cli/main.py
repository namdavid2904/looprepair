"""Typer CLI entrypoint: smoke-status, repair, batch."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

import typer
from pydantic import ValidationError

from looprepair.cli.adapters import resolve_lab, resolve_repair
from looprepair.contracts.models import Scenario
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


@app.command("repair")
def repair_cmd(
    project: str = typer.Option(..., "--project"),
    vul_id: str = typer.Option(..., "--vul-id"),
    bug_json: Path = typer.Option(..., "--bug-json", exists=True, dir_okay=False),
    work_dir: Path = typer.Option(..., "--work-dir"),
    runs_dir: Path | None = typer.Option(None, "--runs-dir"),
    run_id: str | None = typer.Option(None, "--run-id"),
    resume: bool | None = typer.Option(None, "--resume/--no-resume"),
    source_hash: str | None = typer.Option(None, "--source-hash"),
    source_path: list[Path] = typer.Option([], "--source-path"),
    lab: str = typer.Option("fake", "--lab"),
    repair_name: str = typer.Option("fake", "--repair"),
    model_name: str | None = typer.Option(None, "--model-name"),
    experiment_id: str | None = typer.Option(None, "--experiment-id"),
    max_attempts: int | None = typer.Option(None, "--max-attempts"),
) -> None:
    """Run one scenario through the control-plane orchestrator."""
    try:
        lab_adapter = resolve_lab(lab)
        repair_adapter = resolve_repair(repair_name)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    settings_kwargs: dict = {}
    if runs_dir is not None:
        settings_kwargs["runs_dir"] = runs_dir
    if model_name is not None:
        settings_kwargs["model_name"] = model_name
    if experiment_id is not None:
        settings_kwargs["experiment_id"] = experiment_id
    if max_attempts is not None:
        settings_kwargs["max_attempts"] = max_attempts
    settings = Settings(**settings_kwargs)

    rid = run_id or _mint_run_id()
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        scenario = Scenario(
            project=project,
            vul_id=vul_id,
            run_id=rid,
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
    report = orch.run(
        scenario,
        source_hash=_resolve_source_hash(source_hash, source_path),
        resume=resume,
    )
    typer.echo(
        f"run_id={report.run_id} final_outcome={report.final_outcome} "
        f"plausible={report.plausible} llm_calls={report.llm_calls}"
    )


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
        if report.final_outcome is None and report.errors:
            typer.echo(f"smoke-status failed: {report.errors}", err=True)
            raise typer.Exit(code=1)
        typer.echo("ok")


def main() -> None:
    app()


if __name__ == "__main__":
    main()