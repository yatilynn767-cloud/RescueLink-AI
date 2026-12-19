
import pytest

from app.core.rate_limit import (
    login_limiter,
    refresh_limiter,
)


@pytest.fixture(autouse=True)
def reset_rate_limiters():

    limiters = (
        login_limiter,
        refresh_limiter,
    )

    for limiter in limiters:

        with limiter._lock:
            limiter._attempts.clear()

    yield

    for limiter in limiters:

        with limiter._lock:
            limiter._attempts.clear()
