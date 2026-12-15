from typer.testing import CliRunner

from looprepair.cli.main import app

runner = CliRunner()


def test_smoke_status_exits_zero() -> None:
    result = runner.invoke(app, ["smoke-status"])
    assert result.exit_code == 0, result.output
    assert "ok" in result.output.lower()