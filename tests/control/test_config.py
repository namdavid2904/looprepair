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
