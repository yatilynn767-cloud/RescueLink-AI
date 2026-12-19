from collections import Counter

from fastapi import FastAPI

from backend.app.api.v1.device_security_router import (
    router,
)

from backend.app.api.v1.device_enrollments import (
    router as device_enrollment_router,
)

from backend.app.api.v1.admin_device_enrollments import (
    router as admin_device_enrollment_router,
)

from backend.app.api.v1.device_credentials import (
    router as device_credential_router,
)

from backend.app.api.v1.admin_revocations import router as admin_revocation_router
from backend.app.api.v1.offline_security import router as offline_router

EXPECTED_ENDPOINTS = {
    ("POST", "/api/v1/admin/revocations"),
    ("POST", "/api/v1/admin/teams/{team_id}/access"),
    ("GET", "/api/v1/offline/trust"),
    ("GET", "/api/v1/offline/revocations"),
    ("GET", "/api/v1/offline/team-directory"),
    (
        "POST",
        "/api/v1/team/device-enrollments/challenges",
    ),
    (
        "POST",
        "/api/v1/team/device-enrollments/{challenge_id}/complete",
    ),
    (
        "GET",
        "/api/v1/team/device-enrollments/{enrollment_id}",
    ),
    (
        "POST",
        "/api/v1/admin/device-enrollments/{enrollment_id}/decision",
    ),
    (
        "GET",
        "/api/v1/team/devices/{device_id}/credential",
    ),
}


HTTP_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "trace",
}


def create_test_app():

    app = FastAPI()

    app.include_router(
        router,
        prefix="/api/v1",
    )

    return app


def test_all_security_endpoints_registered():

    app = create_test_app()

    paths = app.openapi()["paths"]

    actual_endpoints = {
        (method.upper(), path)
        for path, operations in paths.items()
        for method in operations
        if method.lower() in HTTP_METHODS
    }

    missing = EXPECTED_ENDPOINTS - actual_endpoints

    assert not missing, f"Missing endpoints: {missing}"


def test_no_duplicate_security_endpoints():

    registered = []

    source_routers = (
        device_enrollment_router,
        admin_device_enrollment_router,
        device_credential_router,
        admin_revocation_router,
        offline_router,
    )

    for source_router in source_routers:

        for route in source_router.routes:

            for method in getattr(
                route,
                "methods",
                set(),
            ):

                endpoint = (
                    method,
                    f"/api/v1{route.path}",
                )

                registered.append(endpoint)

    counts = Counter(registered)

    duplicates = {endpoint: count for endpoint, count in counts.items() if count > 1}

    assert not duplicates, f"Duplicate endpoints: {duplicates}"

    assert set(registered) == EXPECTED_ENDPOINTS


def test_openapi_schema_generation():

    app = create_test_app()

    schema = app.openapi()

    paths = schema["paths"]

    for method, path in EXPECTED_ENDPOINTS:

        assert path in paths

        assert method.lower() in paths[path]


def test_admin_idempotency_header_required():

    app = create_test_app()

    schema = app.openapi()

    operation = schema["paths"][
        "/api/v1/admin/device-enrollments/{enrollment_id}/decision"
    ]["post"]

    parameters = operation["parameters"]

    headers = [parameter for parameter in parameters if parameter["in"] == "header"]

    assert any(
        header["name"].lower() == "idempotency-key" and header["required"] is True
        for header in headers
    )


def test_enrollment_http_status_codes():
    paths = create_test_app().openapi()["paths"]
    assert "201" in paths["/api/v1/team/device-enrollments/challenges"]["post"]["responses"]
    assert "202" in paths["/api/v1/team/device-enrollments/{challenge_id}/complete"]["post"]["responses"]
