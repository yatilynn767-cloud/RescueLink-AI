import os

import pytest

from app.core.config import get_settings


# Run before importing application modules or collecting test modules.
settings = get_settings()

local_hosts = ("localhost", "127.0.0.1", "::1")

is_local_test = settings.database_host in local_hosts

is_docker_test = (
    settings.database_host == "db"
    and os.environ.get("RESCUELINK_DOCKER_TEST") == "1"
    and os.path.isfile("/.dockerenv")
)

if (
    settings.app_env != "testing"
    or settings.database_name != "rescuelink_test"
    or not (is_local_test or is_docker_test)
):
    raise pytest.UsageError(
        "Tests require APP_ENV=testing, "
        "DATABASE_NAME=rescuelink_test, and an approved test host"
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
