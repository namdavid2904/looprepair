"""Validated control-plane settings."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Budgets and identity labels for one control-plane process.

    ``config_fingerprint()`` hashes all experiment-affecting fields on this
    object. Ops-only fields (``runs_dir``, ``resume_by_default``) are excluded
    so path/cwd and invoke-time resume toggles do not bust the analyze cache.
    New semantic Settings fields are included automatically via model_dump.
    """

    model_config = SettingsConfigDict(env_prefix="LOOPREPAIR_", extra="ignore")

    # Excluded from config_fingerprint (ops / invoke-time only).
    _FINGERPRINT_EXCLUDE: ClassVar[frozenset[str]] = frozenset(
        {"runs_dir", "resume_by_default"}
    )

    runs_dir: Path = Path("runs")
    max_attempts: int = Field(default=3, ge=1)
    resume_by_default: bool = True
    model_name: str | None = None
    experiment_id: str | None = None
    # Optional experiment labels (e.g. ablation tags) stored on Settings itself.
    fingerprint_extra: dict[str, str] = Field(default_factory=dict)

    def config_fingerprint(self) -> str:
        """Canonical fingerprint for analysis_cache_key and RunReport (no secrets).

        Derived only from this Settings instance — callers do not pass a separate
        fingerprint. Lab-owned knobs are layered in the lab adapter later.
        """
        raw_dump: dict[str, Any] = self.model_dump(mode="json")
        payload = {
            key: value
            for key, value in raw_dump.items()
            if key not in self._FINGERPRINT_EXCLUDE
        }
        if "fingerprint_extra" in payload and isinstance(payload["fingerprint_extra"], dict):
            payload["fingerprint_extra"] = dict(
                sorted(payload["fingerprint_extra"].items())
            )
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
