"""Shared fixtures: a sample bug.json and a fake lab with an in-memory filesystem."""

from __future__ import annotations

import json
import shlex
from collections.abc import Callable
from pathlib import Path

import pytest

from looprepair.contracts.models import Scenario
from looprepair.validation.runner import CommandResult

BUG_DIR = "/data/vulnloc/libtiff/CVE-2016-3186"
SOURCE = f"{BUG_DIR}/src/tools/gif2tiff.c"
BUG_JSON = {
    "project": {"name": "libtiff"},
    "name": "CVE-2016-3186",
    "binary": "src/tools/gif2tiff",
    "source-directory": "src",
    "build": {
        "directory": "src",
        "commands": {"clean": "make clean", "prebuild": "./configure", "build": "make -j4"},
        "sanitizerflags": "-fsanitize=address",
    },
    "crash": {"command": "$POC /tmp/out.tiff", "input": "./exploit", "expected-exit-code": 0},
}
ORIGINAL = "".join(f"line {i}\n" for i in range(1, 11))


class FakeLab:
    """Answers the shell commands the engine sends, using a dict as the file system.

    build(files) and pov(files) decide the build / PoV results from the current
    file contents, so a test can say "the PoV passes once the fix is in".
    """

    def __init__(
        self,
        build: Callable[[dict], CommandResult] | None = None,
        pov: Callable[[dict], CommandResult] | None = None,
    ) -> None:
        self.files = {f"{BUG_DIR}/bug.json": json.dumps(BUG_JSON), SOURCE: ORIGINAL}
        self.build = build or (lambda files: CommandResult(0))
        self.pov = pov or (lambda files: CommandResult(0 if "FIXED" in files[SOURCE] else 1))
        self.fail_restore = False
        self.calls: list[dict] = []

    def run(self, command, *, cwd=None, env=None, timeout_seconds=None, stdin=None):
        self.calls.append({"command": command, "cwd": cwd, "env": env, "timeout": timeout_seconds})
        if command == BUG_JSON["build"]["commands"]["build"]:
            return self.build(self.files)
        if command.startswith(f"{BUG_DIR}/src/tools/gif2tiff "):
            return self.pov(self.files)
        if command.startswith("find "):
            name = shlex.split(command)[-1]
            hits = [p for p in self.files if p.endswith("/" + name)]
            return CommandResult(0, stdout="".join(h + "\n" for h in hits))
        if command.startswith("cp ") and "&& rm -f" in command:
            if self.fail_restore:
                return CommandResult(1, stderr="permission denied")
            src, dst = shlex.split(command.split("&&")[0])[1:3]
            self.files[dst] = self.files.pop(src)
            return CommandResult(0)
        if command.startswith("cp "):
            src, dst = shlex.split(command)[1:3]
            self.files[dst] = self.files[src]
            return CommandResult(0)
        if command.startswith("cat > "):
            self.files[shlex.split(command)[-1]] = stdin
            return CommandResult(0)
        if command.startswith("cat "):
            path = shlex.split(command)[-1]
            if path not in self.files:
                return CommandResult(1, stderr="No such file")
            return CommandResult(0, stdout=self.files[path])
        return CommandResult(0)

    def commands(self) -> list[str]:
        return [c["command"] for c in self.calls]


def make_scenario(run_id: str = "run-1") -> Scenario:
    return Scenario(
        project="libtiff",
        vul_id="CVE-2016-3186",
        run_id=run_id,
        bug_json=Path(f"{BUG_DIR}/bug.json"),
        work_dir=Path(BUG_DIR),
    )


@pytest.fixture
def scenario() -> Scenario:
    return make_scenario()
