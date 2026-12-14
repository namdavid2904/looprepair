"""Validation files inside the control plane's run directory.

Paths come from control's ArtifactStore.run_dir(), so every segment
(project / vul_id / run_id) goes through assert_artifact_id and the layout
matches Nam's checkpoints:

    runs/<project>/<vul_id>/<run_id>/
        analyze.json, validate_attempt_<N>.json, report.json   (control)
        validation/
            baseline.json                                      unpatched PoV, must crash
            attempt_<N>/<candidate_id>/
                patch.diff  build.log  pov.log  validation.json

Candidates live under their attempt, so a candidate_id reused in a later
attempt never overwrites an earlier one. Artifact refs are relative to runs/,
e.g. "libtiff/CVE-2016-3186/run-1/validation/attempt_1/3f2c9d0e1b7a/patch.diff".
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from looprepair.contracts.ids import assert_artifact_id
from looprepair.control.artifacts import ArtifactStore

SUBDIR = "validation"


class ValidationArtifacts:
    def __init__(self, runs_root: str | Path = "runs") -> None:
        self.root = Path(runs_root)
        self._runs = ArtifactStore(self.root)

    def validation_dir(self, project: str, vul_id: str, run_id: str) -> Path:
        return self._runs.run_dir(project, vul_id, run_id) / SUBDIR

    def baseline_path(self, project: str, vul_id: str, run_id: str) -> Path:
        return self.validation_dir(project, vul_id, run_id) / "baseline.json"

    def candidate_dir(
        self, project: str, vul_id: str, run_id: str, attempt: int, candidate_id: str
    ) -> Path:
        candidate_id = assert_artifact_id(candidate_id, field_name="candidate_id")
        if attempt < 1:
            raise ValueError(f"attempt must be >= 1, got {attempt}")
        return self.validation_dir(project, vul_id, run_id) / f"attempt_{attempt}" / candidate_id

    def ref(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def write_text(self, path: Path, text: str) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)  # atomic: an interrupted run never leaves half a file
        return self.ref(path)

    def write_json(self, path: Path, data: dict[str, Any]) -> str:
        return self.write_text(path, json.dumps(data, indent=2, sort_keys=True))

    def read_json(self, path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def iter_validations(self, project: str, vul_id: str, run_id: str) -> Iterator[dict]:
        folder = self.validation_dir(project, vul_id, run_id)
        records = [
            json.loads(p.read_text(encoding="utf-8"))
            for p in folder.glob("attempt_*/*/validation.json")
        ]
        records.sort(key=lambda r: (r.get("attempt", 0), r.get("candidate_id", "")))
        yield from records

    def iter_runs(self) -> Iterator[tuple[str, str, str]]:
        """Every (project, vul_id, run_id) that has validation artifacts."""
        for folder in sorted(self.root.glob(f"*/*/*/{SUBDIR}")):
            run = folder.parent
            yield run.parent.parent.name, run.parent.name, run.name
