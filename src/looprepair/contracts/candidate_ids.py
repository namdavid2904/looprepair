"""Shared deterministic candidate IDs for ranking and validation."""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from looprepair.contracts.models import Candidate


_ID_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def candidate_id(candidate: Candidate) -> str:
    """Return the same safe, deterministic ID for ranking and validation."""
    supplied = candidate.metadata.get("candidate_id")

    if supplied:
        cleaned = _ID_SAFE.sub("-", str(supplied)).strip("-_.")[:128]
        if cleaned:
            return cleaned

    content = json.dumps(
        {
            "patched_function": candidate.patched_function,
            "start_line": candidate.start_line,
            "end_line": candidate.end_line,
            "file": candidate.metadata.get("file"),
            "diff": candidate.metadata.get("diff"),
        },
        sort_keys=True,
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
