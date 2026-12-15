from looprepair.control.fakes import FakeLab, FakeRepair
from looprepair.contracts.models import ValidateOutcome


def test_control_fakes_are_importable() -> None:
    lab = FakeLab([ValidateOutcome.ACCEPT])
    repair = FakeRepair()
    assert lab is not None and repair is not None