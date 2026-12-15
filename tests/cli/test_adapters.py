import json
from pathlib import Path

import pytest

from looprepair.cli.adapters import (
    RepairBuildContext,
    load_repair_input,
    resolve_lab,
    resolve_repair,
)
from looprepair.control.config import Settings
from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab, FakeRepair
from looprepair.repair.engine import RepairEngine
from looprepair.repair.provider import MODEL_SNAPSHOT


def _ctx(tmp_path: Path, bug: Path, **kwargs: object) -> RepairBuildContext:
    return RepairBuildContext(
        settings=Settings(runs_dir=tmp_path / "runs", max_attempts=2),
        project="example",
        vul_id="sum-regression",
        bug_json=bug,
        **kwargs,  # type: ignore[arg-type]
    )


def _write_repair_bug(
    path: Path, *, patched: str = "int total(int a, int b) { return a + b; }"
) -> None:
    path.write_text(
        json.dumps(
            {
                "source": "int total(int a, int b) { return a - b; }",
                "expected_behavior": "Return the sum of the two operands.",
                "first_line": 1,
                "source_file": "src/total.c",
                "patched_function": patched,
            }
        ),
        encoding="utf-8",
    )


def test_resolve_fake_lab_and_repair() -> None:
    assert isinstance(resolve_lab("fake"), FakeLab)
    assert isinstance(resolve_repair("fake"), FakeRepair)


def test_unknown_lab_fails_loud() -> None:
    with pytest.raises(ConfigError, match="lab adapter"):
        resolve_lab("docker")


def test_unknown_repair_fails_loud() -> None:
    with pytest.raises(ConfigError, match="repair adapter"):
        resolve_repair("not-a-backend")


def test_mock_repair_builds_engine(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    adapter = resolve_repair("mock", _ctx(tmp_path, bug))
    assert isinstance(adapter, RepairEngine)


def test_mock_repair_requires_patched_or_response(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text(
        json.dumps(
            {
                "source": "int total(int a, int b) { return a - b; }",
                "expected_behavior": "Return the sum of the two operands.",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="mock_response|patched_function"):
        resolve_repair("mock", _ctx(tmp_path, bug))


def test_openai_requires_ledger(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    with pytest.raises(ConfigError, match="--ledger"):
        resolve_repair("openai", _ctx(tmp_path, bug))


def test_openai_requires_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    with pytest.raises(ConfigError, match="CREDENTIAL_MISSING|openai provider"):
        resolve_repair(
            "openai",
            _ctx(tmp_path, bug, ledger_path=tmp_path / "ledger.sqlite3"),
        )


def test_openai_rejects_mismatched_model_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key-not-used")
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    ctx = RepairBuildContext(
        settings=Settings(
            runs_dir=tmp_path / "runs",
            model_name="other-model",
            max_attempts=2,
        ),
        project="example",
        vul_id="sum-regression",
        bug_json=bug,
        ledger_path=tmp_path / "ledger.sqlite3",
    )
    with pytest.raises(ConfigError, match="must match"):
        resolve_repair("openai", ctx)


def test_load_repair_input_nested(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text(
        json.dumps(
            {
                "repair_input": {
                    "source": "int f(void){return 0;}",
                    "expected_behavior": "Return one.",
                    "first_line": 1,
                    "source_file": "f.c",
                }
            }
        ),
        encoding="utf-8",
    )
    approved = load_repair_input(bug)
    assert approved.source.startswith("int f")
    assert MODEL_SNAPSHOT  # snapshot constant still importable for openai path
