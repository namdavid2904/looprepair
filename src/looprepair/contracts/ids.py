"""Single-segment IDs for artifact roots (project / vul_id / run_id)."""

from __future__ import annotations

from pathlib import Path


def assert_artifact_id(value: str, *, field_name: str = "id") -> str:
    """Require a non-empty single path segment (no traversal or separators)."""
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{field_name} must be a non-empty string")
    if value in {".", ".."} or "/" in value or "\\" in value or "\0" in value:
        raise ValueError(
            f"{field_name} must be a single path segment, got {value!r}"
        )
    if Path(value).parts != (value,):
        raise ValueError(
            f"{field_name} must be a single path segment, got {value!r}"
        )
    return value
