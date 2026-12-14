"""Typed control-plane error hierarchy tests."""

from looprepair.control.errors import (
    ArtifactError,
    ConfigError,
    ControlError,
    PolicyError,
)


def test_error_hierarchy() -> None:
    assert issubclass(ArtifactError, ControlError)
    assert issubclass(ConfigError, ControlError)
    assert issubclass(PolicyError, ControlError)
    err = ArtifactError("corrupt analyze.json")
    assert str(err) == "corrupt analyze.json"
