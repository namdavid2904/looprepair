"""Run shell commands in the LoopRepair Docker container (or locally).

The engine only talks to a Runner, so unit tests use a fake one and need
no Docker. DockerRunner targets the container Batuhan's setup_lab.sh
creates (name: LoopRepair).
"""

from __future__ import annotations

import shlex
import signal
import subprocess
import time
import uuid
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
        marker = f"looprepair-exec-{uuid.uuid4().hex}"
        marked_env = dict(env or {})
        marked_env["LOOPREPAIR_EXEC_MARKER"] = marker
        wrapped = f"export LOOPREPAIR_EXEC_MARKER={shlex.quote(marker)}; {command}"
        argv = self.build_argv(
            wrapped,
            cwd=cwd,
            env=marked_env,
            timeout_seconds=timeout_seconds,
            interactive=stdin is not None,
        )
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if stdin is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="ignore",
                start_new_session=True,
            )
        except OSError as exc:
            return CommandResult(None, "", str(exc), time.monotonic() - start, False)

        try:
            stdout, stderr = proc.communicate(
                input=stdin,
                timeout=(timeout_seconds + 30) if timeout_seconds else None,
            )
        except subprocess.TimeoutExpired:
            self._stop_exec(proc, marker)
            stdout, stderr = proc.communicate()
            return CommandResult(
                None, stdout or "", stderr or "", time.monotonic() - start, True
            )
        except KeyboardInterrupt:
            self._stop_exec(proc, marker)
            raise

        return CommandResult(
            returncode=proc.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            duration=time.monotonic() - start,
            timed_out=bool(timeout_seconds) and proc.returncode in TIMEOUT_EXIT_CODES,
        )

    def _stop_exec(self, proc: subprocess.Popen[str], marker: str) -> None:
        """Kill the host docker client and any in-container work for this call."""
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGKILL)
        except OSError:
            pass
        # docker exec does not forward Ctrl+C into the container; stop orphans.
        cleanup = [
            self.docker,
            "exec",
            self.container,
            "bash",
            "-c",
            f"pkill -9 -f {shlex.quote(marker)} || true",
        ]
        try:
            subprocess.run(cleanup, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass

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

    def _stop_exec(self, proc: subprocess.Popen[str], marker: str) -> None:
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass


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
