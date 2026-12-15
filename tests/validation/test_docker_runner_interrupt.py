"""DockerRunner stops in-container work when the host call is interrupted."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from looprepair.validation.runner import DockerRunner


def test_keyboard_interrupt_kills_host_and_container_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = DockerRunner(container="LoopRepair", docker="docker")
    seen: dict[str, object] = {}

    class FakeProc:
        def __init__(self) -> None:
            self.killed = False

        def poll(self) -> int | None:
            return None if not self.killed else 0

        def send_signal(self, sig: int) -> None:
            seen["signal"] = sig
            self.killed = True

        def communicate(self, input=None, timeout=None):  # noqa: A002, ANN001
            raise KeyboardInterrupt

        def wait(self, timeout=None) -> int:  # noqa: ANN001
            return 0

    def fake_popen(argv, **kwargs):  # noqa: ANN001
        seen["argv"] = argv
        seen["start_new_session"] = kwargs.get("start_new_session")
        return FakeProc()

    def fake_run(argv, **kwargs):  # noqa: ANN001
        seen["cleanup"] = argv
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("looprepair.validation.runner.subprocess.Popen", fake_popen)
    monkeypatch.setattr("looprepair.validation.runner.subprocess.run", fake_run)

    with pytest.raises(KeyboardInterrupt):
        runner.run("sleep 999", timeout_seconds=5)

    assert seen["start_new_session"] is True
    assert "LOOPREPAIR_EXEC_MARKER" in " ".join(seen["argv"])  # type: ignore[arg-type]
    cleanup = seen["cleanup"]
    assert cleanup[0:3] == ["docker", "exec", "LoopRepair"]  # type: ignore[index]
    assert "pkill" in cleanup[-1]  # type: ignore[index]
