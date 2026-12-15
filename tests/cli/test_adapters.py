import json
from pathlib import Path

import pytest

from looprepair.cli.adapters import (
    LabBuildContext,
    RepairBuildContext,
    load_repair_input,
    preflight_repair,
    resolve_lab,
    resolve_model_name,
    resolve_repair,
)
from looprepair.control.config import Settings
from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab, FakeRepair
from looprepair.lab.docker_lab import DockerLab
from looprepair.repair.engine import RepairEngine
from looprepair.repair.provider import MODEL_SNAPSHOT
from looprepair.validation import DockerRunner, ValidationEngine

CONTAINER_BUG = Path("/data/vulnloc/libtiff/CVE-2016-3186/bug.json")


def _ctx(tmp_path: Path, bug: Path, **kwargs: object) -> RepairBuildContext:
    defaults: dict = {
        "settings": Settings(runs_dir=tmp_path / "runs", max_attempts=2, model_name="mock"),
        "project": "example",
        "vul_id": "sum-regression",
        "bug_json": bug,
        "lab_name": "fake",
    }
    defaults.update(kwargs)
    return RepairBuildContext(**defaults)  # type: ignore[arg-type]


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
    with pytest.raises(ConfigError, match="unknown lab adapter"):
        resolve_lab("not-a-backend")


def test_docker_lab_requires_build_context() -> None:
    with pytest.raises(ConfigError, match="requires build context"):
        resolve_lab("docker")


def test_docker_lab_wires_validation_to_run_settings(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs", model_name="mock")
    lab = resolve_lab(" Docker ", LabBuildContext(settings=settings, container="lr-test"))
    assert isinstance(lab, DockerLab)
    assert isinstance(lab.runner, DockerRunner)
    assert lab.runner.container == "lr-test"
    assert isinstance(lab.validator, ValidationEngine)
    # Same runner, same artifact root as ArtifactStore, same cache/baseline fingerprint.
    assert lab.validator.runner is lab.runner
    assert lab.validator.store.root == tmp_path / "runs"
    assert lab.validator.config_fingerprint == settings.config_fingerprint()


def test_docker_lab_rejects_blank_container(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path / "runs")
    with pytest.raises(ConfigError, match="--container"):
        resolve_lab("docker", LabBuildContext(settings=settings, container="  "))


def test_fake_lab_ignores_build_context(tmp_path: Path) -> None:
    lab = resolve_lab("fake", LabBuildContext(settings=Settings(runs_dir=tmp_path)))
    assert isinstance(lab, FakeLab)


@pytest.mark.parametrize("repair", ["mock", "openai"])
def test_docker_lab_needs_host_repair_input(tmp_path: Path, repair: str) -> None:
    ctx = _ctx(tmp_path, CONTAINER_BUG, lab_name="docker", ledger_path=None)
    with pytest.raises(ConfigError, match="--repair-input"):
        preflight_repair(repair, ctx)


def test_docker_lab_mock_repair_reads_repair_input(tmp_path: Path) -> None:
    approved = tmp_path / "approved.json"
    _write_repair_bug(approved)
    ctx = _ctx(tmp_path, CONTAINER_BUG, lab_name="docker", repair_input=approved)
    preflight_repair("mock", ctx)
    assert isinstance(resolve_repair("mock", ctx), RepairEngine)


def test_docker_lab_fake_repair_needs_no_repair_input(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, CONTAINER_BUG, lab_name="docker")
    preflight_repair("fake", ctx)
    assert isinstance(resolve_repair("fake", ctx), FakeRepair)


def test_repair_input_overrides_bug_json_on_host(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    approved = tmp_path / "approved.json"
    _write_repair_bug(approved)
    ctx = _ctx(tmp_path, bug, repair_input=approved)
    assert isinstance(resolve_repair("mock", ctx), RepairEngine)


def test_unknown_repair_fails_loud() -> None:
    with pytest.raises(ConfigError, match="repair adapter"):
        resolve_repair("not-a-backend")


def test_resolve_model_name_forces_backend_identity() -> None:
    assert resolve_model_name("fake", None) == "fake"
    assert resolve_model_name("mock", None) == "mock"
    assert resolve_model_name("openai", None) == MODEL_SNAPSHOT
    with pytest.raises(ConfigError, match="incompatible"):
        resolve_model_name("mock", MODEL_SNAPSHOT)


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
        resolve_repair(
            "openai",
            _ctx(
                tmp_path,
                bug,
                settings=Settings(
                    runs_dir=tmp_path / "runs",
                    model_name=MODEL_SNAPSHOT,
                    max_attempts=2,
                ),
                allow_fake_lab=True,
            ),
        )


def test_openai_requires_allow_fake_lab(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    with pytest.raises(ConfigError, match="allow-fake-lab"):
        resolve_repair(
            "openai",
            _ctx(
                tmp_path,
                bug,
                settings=Settings(
                    runs_dir=tmp_path / "runs",
                    model_name=MODEL_SNAPSHOT,
                    max_attempts=2,
                ),
                ledger_path=tmp_path / "ledger.sqlite3",
            ),
        )


def test_ledger_rejected_for_non_openai(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    with pytest.raises(ConfigError, match="--ledger is only valid"):
        resolve_repair(
            "mock",
            _ctx(tmp_path, bug, ledger_path=tmp_path / "ledger.sqlite3"),
        )


def test_openai_requires_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    with pytest.raises(ConfigError, match="CREDENTIAL_MISSING|openai provider"):
        resolve_repair(
            "openai",
            _ctx(
                tmp_path,
                bug,
                settings=Settings(
                    runs_dir=tmp_path / "runs",
                    model_name=MODEL_SNAPSHOT,
                    max_attempts=2,
                ),
                ledger_path=tmp_path / "ledger.sqlite3",
                allow_fake_lab=True,
            ),
        )


def test_openai_ledger_directory_is_config_error(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    _write_repair_bug(bug)
    ledger_dir = tmp_path / "not-a-file"
    ledger_dir.mkdir()
    with pytest.raises(ConfigError, match="budget ledger rejected"):
        resolve_repair(
            "openai",
            _ctx(
                tmp_path,
                bug,
                settings=Settings(
                    runs_dir=tmp_path / "runs",
                    model_name=MODEL_SNAPSHOT,
                    max_attempts=2,
                ),
                ledger_path=ledger_dir,
                allow_fake_lab=True,
            ),
        )


def test_preflight_catches_mock_without_running(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid repair input|mock_response"):
        preflight_repair("mock", _ctx(tmp_path, bug))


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
