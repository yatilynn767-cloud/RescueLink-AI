
import pytest

from app.core.errors import APIError
from app.core.rate_limit import RateLimiter


def test_requests_within_limit():

    limiter = RateLimiter(
        limit=3,
        window_seconds=60,
    )

    for _ in range(3):
        limiter.check("client-a")


def test_requests_over_limit_rejected():

    limiter = RateLimiter(
        limit=3,
        window_seconds=60,
    )

    for _ in range(3):
        limiter.check("client-a")

    with pytest.raises(APIError) as error:
        limiter.check("client-a")

    assert error.value.status_code == 429
    assert error.value.code == "RATE_LIMITED"


def test_clients_have_separate_limits():

    limiter = RateLimiter(
        limit=1,
        window_seconds=60,
    )

    limiter.check("client-a")
    limiter.check("client-b")

    with pytest.raises(APIError):
        limiter.check("client-a")


def test_rate_limit_window_expires(monkeypatch):

    current = [100.0]

    monkeypatch.setattr(
        "app.core.rate_limit.monotonic",
        lambda: current[0],
    )

    limiter = RateLimiter(
        limit=1,
        window_seconds=60,
    )

    limiter.check("client-a")

    current[0] += 61

    limiter.check("client-a")


def test_rate_limiter_storage_is_bounded():

    limiter = RateLimiter(
        limit=1,
        window_seconds=60,
        max_keys=2,
    )

    limiter.check("client-a")
    limiter.check("client-b")

    with pytest.raises(APIError) as error:
        limiter.check("client-c")

    assert error.value.status_code == 429
