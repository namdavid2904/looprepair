"""Budget limits and retry bookkeeping use offline request accounting only."""

from concurrent.futures import ThreadPoolExecutor
from datetime import date
from decimal import Decimal

import pytest

from looprepair.platform.experiment_budget import Budget, Rates
from looprepair.platform.experiments import ModelSettings

VERIFY_DATE = date(2026, 12, 13)


@pytest.fixture
def settings():
    return ModelSettings(
        provider="openai",
        model="gpt-4o-mini-2024-07-18",
        temperature=1,
        top_p=1,
        max_output_tokens=100,
        request_timeout_seconds=10,
        max_retries=1,
    )


@pytest.fixture
def rates(settings):
    return Rates(
        provider=settings.provider,
        model=settings.model,
        input_per_million=Decimal("0.15"),
        output_per_million=Decimal("0.60"),
        verified_on=VERIFY_DATE,
        valid_through=VERIFY_DATE,
        source="https://developers.openai.com/api/docs/pricing",
    )


def test_estimation_uses_worst_case_uncached_price(rates):
    assert rates.estimate(1_000_000, 1_000_000) == 750_000
    assert rates.estimate(1, 1) == 1
    with pytest.raises(ValueError, match="negative"):
        rates.estimate(0, -1)


def test_budget_atomic_reservation_and_duplicate_prevention(tmp_path, settings, rates):
    database = tmp_path / "budget.db"
    first = Budget(database, settings, rates, 100)
    second = Budget(database, settings, rates, 100)
    request = first.reserve("operation", 100, today=VERIFY_DATE)
    assert request.timeout_seconds == 10 and request.max_output_tokens == 100
    assert first.totals()["held_microdollars"] == 75
    with pytest.raises(ValueError, match="unresolved"):
        second.reserve("another", 100, today=VERIFY_DATE)
    with pytest.raises(ValueError, match="unresolved"):
        second.settle(request, success=True, actual_model="alternative", tokens=(10, 10))
    with pytest.raises(ValueError, match="exceeded"):
        second.settle(request, success=True, actual_model=settings.model, tokens=(101, 0))
    assert first.totals()["held_microdollars"] == 75
    second.settle(request, success=True, actual_model=settings.model, tokens=(10, 10))
    assert first.totals()["accounted_microdollars"] == 8
    with pytest.raises(ValueError, match="already completed"):
        first.reserve("operation", 100, today=VERIFY_DATE)
    first.reserve("another", 100, today=VERIFY_DATE)
    assert second.totals()["reserved_requests"] == 2


def test_budget_counts_failed_requests_and_bounded_retries(tmp_path, settings, rates):
    database = tmp_path / "budget.db"
    budget = Budget(database, settings, rates, 151)
    for attempt in (1, 2):
        caps = budget.reserve("repair-operation", 100, today=VERIFY_DATE)
        assert caps.attempt == attempt
        budget.settle(caps, success=False, actual_model=settings.model)
    with pytest.raises(ValueError, match="retry limit"):
        budget.reserve("repair-operation", 1, today=VERIFY_DATE)
    with pytest.raises(ValueError, match="exhausted"):
        budget.reserve("different-operation", 1, today=VERIFY_DATE)
    assert budget.totals() == {
        "reserved_requests": 2,
        "reserved_retries": 1,
        "held_microdollars": 0,
        "accounted_microdollars": 150,
        "known_input_tokens": None,
        "known_output_tokens": None,
    }


def test_budget_fails_closed_on_stale_or_different_terms(tmp_path, settings, rates):
    database = tmp_path / "budget.db"
    budget = Budget(database, settings, rates)
    with pytest.raises(ValueError, match="expired"):
        budget.reserve("operation", 100, today=date(2026, 12, 14))
    with pytest.raises(ValueError, match="different campaign"):
        Budget(database, settings, rates, 1)
    with pytest.raises(ValueError, match="Phase 1"):
        Budget(database, settings, rates, 2_000_001)
    with pytest.raises(ValueError, match="configured"):
        Budget(database, settings, rates.model_copy(update={"model": "different"}))


def test_concurrent_reservation_only_grants_one_request(tmp_path, settings, rates):
    database = tmp_path / "budget.db"
    budgets = [Budget(database, settings, rates), Budget(database, settings, rates)]

    def try_reserve(index):
        try:
            budgets[index].reserve(f"request-{index}", 100, today=VERIFY_DATE)
        except ValueError as error:
            assert "unresolved" in str(error)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sum(executor.map(try_reserve, range(2))) == 1
