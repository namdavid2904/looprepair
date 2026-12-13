"""Artifact store for validation, under runs/<project>/<vul_id>/.

    runs/<project>/<vul_id>/
        baseline.json                       # unpatched PoV result (must fail)
        candidates/<candidate_id>/
            patch.diff                      # what was validated (sha256 in validation.json)
            build.log
            pov.log
            validation.json                 # full record; ValidateResult.metadata points here

Artifact refs are paths relative to runs/, e.g.
"libtiff/CVE-2016-3186/candidates/a1-3f2c9d0e1b7a/patch.diff", which is the
format the platform import expects (no leading slash).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any


class ArtifactStore:
    def __init__(self, runs_root: str | Path = "runs") -> None:
        self.root = Path(runs_root)

    def case_dir(self, project: str, vul_id: str) -> Path:
        return self.root / project / vul_id

    def candidate_dir(self, project: str, vul_id: str, candidate_id: str) -> Path:
        return self.case_dir(project, vul_id) / "candidates" / candidate_id

    def ref(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def write_text(self, path: Path, text: str) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return self.ref(path)

    def write_json(self, path: Path, data: dict[str, Any]) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)  # atomic: an interrupted run never leaves half a file
        return self.ref(path)

    def read_json(self, path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def iter_validations(self, project: str, vul_id: str) -> Iterator[dict[str, Any]]:
        folder = self.case_dir(project, vul_id) / "candidates"
        if not folder.is_dir():
            return
        records = [
            json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("*/validation.json")
        ]
        records.sort(key=lambda r: (r.get("attempt", 0), r.get("candidate_id", "")))
        yield from records
