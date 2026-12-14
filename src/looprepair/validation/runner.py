"""Run shell commands in the LoopRepair Docker container (or locally).

The engine only talks to a Runner, so unit tests use a fake one and need
no Docker. DockerRunner targets the container Batuhan's setup_lab.sh
creates (name: LoopRepair).
"""

from __future__ import annotations

import shlex
import subprocess
import time
from dataclasses import dataclass
from typing import Protocol

TIMEOUT_EXIT_CODES = (124, 137)  # GNU timeout: 124 after TERM, 137 after KILL


@dataclass
class CommandResult:
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    timed_out: bool = False


class Runner(Protocol):
    def run(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        stdin: str | None = None,
    ) -> CommandResult: ...


class DockerRunner:
    def __init__(self, container: str = "LoopRepair", docker: str = "docker") -> None:
        self.container = container
        self.docker = docker

    def build_argv(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        interactive: bool = False,
    ) -> list[str]:
        argv = [self.docker, "exec"]
        if interactive:
            argv.append("-i")
        if cwd:
            argv += ["-w", cwd]
        for key, value in (env or {}).items():
            argv += ["-e", f"{key}={value}"]
        argv.append(self.container)
        argv += ["bash", "-c", _with_timeout(command, timeout_seconds)]
        return argv

    def run(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        stdin: str | None = None,
    ) -> CommandResult:
        argv = self.build_argv(
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            interactive=stdin is not None,
        )
        start = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                input=stdin,
                capture_output=True,
                text=True,
                errors="ignore",
                timeout=(timeout_seconds + 30) if timeout_seconds else None,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                None, _text(exc.stdout), _text(exc.stderr), time.monotonic() - start, True
            )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration=time.monotonic() - start,
            timed_out=bool(timeout_seconds) and proc.returncode in TIMEOUT_EXIT_CODES,
        )

    def read_file(self, path: str) -> str:
        result = self.run(f"cat {shlex.quote(path)}")
        if result.returncode != 0:
            raise FileNotFoundError(f"{path}: {result.stderr.strip()}")
        return result.stdout


class LocalRunner(DockerRunner):
    """Runs commands with local bash: for use inside the container, and for tests."""

    def __init__(self) -> None:
        super().__init__(container="", docker="")

    def build_argv(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        interactive: bool = False,
    ) -> list[str]:
        exports = "".join(f"export {k}={shlex.quote(v)}; " for k, v in (env or {}).items())
        prefix = f"cd {shlex.quote(cwd)} && " if cwd else ""
        return ["bash", "-c", exports + prefix + _with_timeout(command, timeout_seconds)]


def _with_timeout(command: str, timeout_seconds: int | None) -> str:
    # Kill inside the container: stopping the docker client alone would
    # leave the process running in the lab.
    if not timeout_seconds:
        return command
    return f"timeout --signal=KILL {int(timeout_seconds)}s bash -c {shlex.quote(command)}"


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="ignore")
    return str(value)
