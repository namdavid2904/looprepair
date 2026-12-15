"""Typer CLI entrypoint: smoke-status, repair, batch."""

from __future__ import annotations

import tempfile
from pathlib import Path

import typer

from looprepair.cli.adapters import resolve_lab, resolve_repair
from looprepair.contracts.models import Scenario
from looprepair.control.artifacts import ArtifactStore
from looprepair.control.config import Settings
from looprepair.control.orchestrator import Orchestrator

app = typer.Typer(add_completion=False, no_args_is_help=True)


@app.callback()
def _root() -> None:
    """LoopRepair control plane."""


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