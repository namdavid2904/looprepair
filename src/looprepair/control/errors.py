"""Typed failures for the control plane."""


class ControlError(Exception):
    """Base error for control-plane failures."""


class ArtifactError(ControlError):
    """Checkpoint read/write or validation failure."""


class ConfigError(ControlError):
    """Invalid or missing configuration."""


class PolicyError(ControlError):
    """Illegal stage transition or budget misuse."""
