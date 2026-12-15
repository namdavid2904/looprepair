"""Build the host-side repair inputs used in the Dec 15, 2026 runs.

Reads each vulnerable function straight from the running LoopRepair container,
so line numbers always match the container's sources.

Usage (from the repo root, container running):
    python3 scripts/repro/make_inputs.py
Writes:
    inputs/libtiff-CVE-2016-3186.json        developer-fix control run (--repair mock)
    inputs/openai-libtiff-<CVE>.json         Experiment 1 runs (--repair openai)
"""
import json
import re
import subprocess
from pathlib import Path

CONTAINER = "LoopRepair"
CASES = {
    "CVE-2016-3186": ("tools/gif2tiff.c", "readextension",
                      "Stop at EOF (getc returns -1) instead of passing a negative count "
                      "to fread."),
    "CVE-2017-7595": ("libtiff/tif_jpeg.c", "JPEGSetupEncode",
                      "Reject invalid subsampling/zero values instead of dividing by zero."),
    "CVE-2016-5314": ("libtiff/tif_pixarlog.c", "PixarLogDecode",
                      "Never write past the end of the decode buffer."),
}


def extract(cve: str, rel: str, fn: str) -> tuple[str, int, int]:
    path = f"/data/vulnloc/libtiff/{cve}/src/{rel}"
    text = subprocess.run(["docker", "exec", CONTAINER, "cat", path],
                          capture_output=True, text=True, check=True).stdout
    lines = text.splitlines(keepends=True)
    i = next(k for k, line in enumerate(lines)
             if re.match(rf"\s*{fn}\s*\(", line) and ";" not in line)
    prev = lines[i - 1].strip()
    start = i - 1 if prev and not prev.endswith((";", "}", "*/")) else i
    depth, seen = 0, False
    for end in range(i, len(lines)):
        depth += lines[end].count("{") - lines[end].count("}")
        seen = seen or "{" in lines[end]
        if seen and depth == 0:
            break
    return "".join(lines[start:end + 1]), start + 1, end + 1


def main() -> None:
    out = Path("inputs")
    out.mkdir(exist_ok=True)
    for cve, (rel, fn, why) in CASES.items():
        src, first, last = extract(cve, rel, fn)
        record = {"source": src, "first_line": first, "source_file": rel, "expected_behavior": why}
        (out / f"openai-libtiff-{cve}.json").write_text(json.dumps(record, indent=2))
        print(f"{cve}: {fn} lines {first}-{last}")
        if cve == "CVE-2016-3186":
            # Developer-style fix: also reject the negative EOF value.
            fixed = re.sub(r"count\s*<=\s*255",
                           lambda m: "count >= 0 && " + m.group(0), src, count=1)
            assert fixed != src, "loop condition not found"
            mock = dict(record, patched_function=fixed,
                        expected_behavior="Stop reading extension blocks at EOF (getc returns -1) "
                                          "instead of passing a negative count to fread.")
            (out / f"libtiff-{cve}.json").write_text(json.dumps(mock, indent=2))


if __name__ == "__main__":
    main()
