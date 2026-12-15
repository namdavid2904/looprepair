import pytest

from looprepair.cli.adapters import resolve_lab, resolve_repair
from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab, FakeRepair


def test_resolve_fake_lab_and_repair() -> None:
    assert isinstance(resolve_lab("fake"), FakeLab)
    assert isinstance(resolve_repair("fake"), FakeRepair)


def test_unknown_lab_fails_loud() -> None:
    with pytest.raises(ConfigError, match="lab adapter"):
        resolve_lab("docker")


def test_unknown_repair_fails_loud() -> None:
    with pytest.raises(ConfigError, match="repair adapter"):
        resolve_repair("openai")