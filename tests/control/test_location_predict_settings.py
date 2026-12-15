"""Feature flags enter config_fingerprint and clear predict on no-resume (wiring)."""

from __future__ import annotations

from pathlib import Path

from looprepair.control.config import Settings


def test_location_prediction_changes_config_fingerprint():
    base = Settings(runs_dir=Path("runs"))
    on = Settings(runs_dir=Path("runs"), location_prediction=True)
    assert base.config_fingerprint() != on.config_fingerprint()


def test_trace_ranking_changes_config_fingerprint():
    base = Settings(runs_dir=Path("runs"))
    on = Settings(runs_dir=Path("runs"), trace_ranking=True)
    assert base.config_fingerprint() != on.config_fingerprint()
