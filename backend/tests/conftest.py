import pytest

from app.core.config import get_settings

# Run before importing application modules or collecting test modules.
settings = get_settings()
if (
    settings.app_env != "testing"
    or settings.database_host not in ("localhost", "127.0.0.1", "::1")
    or settings.database_name != "rescuelink_test"
):
    raise pytest.UsageError(
        "Tests require APP_ENV=testing and local DATABASE_NAME=rescuelink_test"
    )

from app.core.rate_limit import (
    login_limiter,
    refresh_limiter,
)

from app.api.v1.applications import (
    application_limiter,
)


@pytest.fixture(autouse=True)
def reset_rate_limiters():

    limiters = (
        login_limiter,
        refresh_limiter,
        application_limiter,
    )

    for limiter in limiters:

        with limiter._lock:
            limiter._attempts.clear()

    yield

    for limiter in limiters:

        with limiter._lock:
            limiter._attempts.clear()
