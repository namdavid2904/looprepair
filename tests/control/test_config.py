"""Settings and config fingerprint tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from looprepair.control.config import Settings


def test_settings_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LOOPREPAIR_MAX_ATTEMPTS", raising=False)
    monkeypatch.delenv("LOOPREPAIR_MODEL_NAME", raising=False)
    s = Settings()
    assert s.max_attempts == 3
    assert s.resume_by_default is True
    assert s.runs_dir == Path("runs")
    assert s.model_name is None
    assert s.experiment_id is None


def test_settings_rejects_non_positive_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOOPREPAIR_MAX_ATTEMPTS", "0")
    with pytest.raises(ValidationError):
        Settings()


def test_config_fingerprint_stable_and_sensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOOPREPAIR_MODEL_NAME", raising=False)
    monkeypatch.delenv("LOOPREPAIR_EXPERIMENT_ID", raising=False)
    monkeypatch.delenv("LOOPREPAIR_MAX_ATTEMPTS", raising=False)
    a = Settings(model_name="m1", experiment_id="e1")
    b = Settings(model_name="m1", experiment_id="e1")
    c = Settings(model_name="m2", experiment_id="e1")
    assert a.config_fingerprint() == b.config_fingerprint()
    assert a.config_fingerprint() != c.config_fingerprint()


def test_fingerprint_includes_settings_labels() -> None:
    """Labels live on Settings; fingerprint is derived — no separate manual pass."""
    a = Settings(model_name="m", fingerprint_extra={"rank": "on"})
    b = Settings(model_name="m", fingerprint_extra={"rank": "off"})
    c = Settings(model_name="m", fingerprint_extra={"rank": "on"})
    assert a.config_fingerprint() != b.config_fingerprint()
    assert a.config_fingerprint() == c.config_fingerprint()
    bare = Settings(model_name="m")
    assert bare.config_fingerprint() != a.config_fingerprint()


def test_fingerprint_ignores_ops_only_fields(tmp_path: Path) -> None:
    """runs_dir / resume_by_default must not change the analyze cache key."""
    base = Settings(model_name="m", experiment_id="e", runs_dir=Path("runs"))
    other_path = Settings(model_name="m", experiment_id="e", runs_dir=tmp_path / "other")
    other_resume = Settings(model_name="m", experiment_id="e", resume_by_default=False)
    assert base.config_fingerprint() == other_path.config_fingerprint()
    assert base.config_fingerprint() == other_resume.config_fingerprint()


def test_fingerprint_changes_when_max_attempts_changes() -> None:
    a = Settings(model_name="m", max_attempts=3)
    b = Settings(model_name="m", max_attempts=5)
    assert a.config_fingerprint() != b.config_fingerprint()
