"""Parse CrashRepair localization.json (stdlib only; runs in the lab container)."""

from __future__ import annotations


def parse_vulnerable_locations(data: object) -> list[dict]:
    """Return ``[{file, line, constraint?}, ...]`` from a localization JSON value.

    Malformed top-level values raise ``ValueError``. Individual bad entries are
    skipped; an empty result is allowed (repair fails loud when prediction needs hunks).
    """
    if not isinstance(data, list):
        raise ValueError("localization must be a JSON list")
    out: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        location = item.get("location")
        if not isinstance(location, str) or ":" not in location:
            continue
        # CrashRepair writes "file:line:column"; upstream LLMRepair.py uses split(":")[1].
        file_part, _, rest = location.partition(":")
        line_part = rest.split(":", 1)[0]
        if not file_part or not line_part.isdigit():
            continue
        line = int(line_part)
        if line < 1:
            continue
        entry: dict = {"file": file_part, "line": line}
        constraint = item.get("constraint")
        if isinstance(constraint, str) and constraint.strip():
            entry["constraint"] = constraint
        out.append(entry)
    return out
