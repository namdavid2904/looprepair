"""Validated control-plane settings."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Budgets and identity labels for one control-plane process."""

    model_config = SettingsConfigDict(env_prefix="LOOPREPAIR_", extra="ignore")

    runs_dir: Path = Path("runs")
    max_attempts: int = Field(default=3, ge=1)
    resume_by_default: bool = True
    model_name: str | None = None
    experiment_id: str | None = None

    def config_fingerprint(self) -> str:
        """Canonical fingerprint for analysis_cache_key and RunReport (no secrets)."""
        payload = {
            "max_attempts": self.max_attempts,
            "model_name": self.model_name,
            "experiment_id": self.experiment_id,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
