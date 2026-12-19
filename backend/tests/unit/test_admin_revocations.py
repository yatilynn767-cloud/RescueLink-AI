from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.dependencies import (
    AdminPrincipal,
    get_current_admin,
)

from app.core.errors import (
    APIError,
    api_error_handler,
)

from backend.app.api.v1.admin_revocations import (
    router,
    AdminRevocationHandler,
    get_revocation_handler,
)

from backend.app.schemas.team_access_request import (
    TeamAccessAction,
    TeamAccessValidationError,
    validate_team_access_request,
)


@pytest.fixture
def client():

    app = FastAPI()

    app.add_exception_handler(
        APIError,
        api_error_handler,
    )

    app.include_router(
        router,
        prefix="/api/v1",
    )

    admin = AdminPrincipal(
        admin_id=uuid4(),
        role="super_admin",
    )

    handler = MagicMock(
        spec=AdminRevocationHandler,
    )

    handler.revoke.side_effect = APIError(
        "SERVICE_UNAVAILABLE",
        "Test publication unavailable",
        503,
    )

    handler.change_team_access.side_effect = APIError(
        "SERVICE_UNAVAILABLE",
        "Test publication unavailable",
        503,
    )

    app.dependency_overrides[get_current_admin] = lambda: admin

    app.dependency_overrides[get_revocation_handler] = lambda: handler

    app.state.test_handler = handler

    with TestClient(app) as test_client:

        yield test_client

    app.dependency_overrides.clear()


def headers():

    return {
        "Idempotency-Key": str(uuid4()),
    }


@pytest.mark.parametrize(
    "action",
    ["suspend", "reinstate"],
)
def test_valid_team_access(action):

    result = validate_team_access_request(
        {
            "action": action,
            "reason": "  Security review  ",
        }
    )

    assert result.action == TeamAccessAction(action)

    assert result.reason == "Security review"


@pytest.mark.parametrize(
    "payload",
    [
        None,
        {},
        [],
        {"action": "delete", "reason": "Test"},
        {"action": "suspend", "reason": ""},
        {"action": "suspend", "reason": None},
        {"action": "suspend", "reason": "   "},
        {"action": "suspend", "reason": "a" * 2001},
        {"action": "suspend", "reason": "a\x00b"},
        {
            "action": "suspend",
            "reason": "Test",
            "extra": True,
        },
    ],
)
def test_invalid_team_access(payload):

    with pytest.raises(TeamAccessValidationError):

        validate_team_access_request(payload)


def test_revocation_route(client):

    response = client.post(
        "/api/v1/admin/revocations",
        headers=headers(),
        json={
            "target_type": "device",
            "target_id": "a" * 64,
            "reason": "Security review",
        },
    )

    assert response.status_code == 503

    client.app.state.test_handler.revoke.assert_called_once()

    client.app.state.test_handler.change_team_access.assert_not_called()


def test_team_access_route(client):

    response = client.post(
        f"/api/v1/admin/teams/{uuid4()}/access",
        headers=headers(),
        json={
            "action": "suspend",
            "reason": "Security review",
        },
    )

    assert response.status_code == 503

    client.app.state.test_handler.change_team_access.assert_called_once()

    client.app.state.test_handler.revoke.assert_not_called()


def test_invalid_revocation(client):

    response = client.post(
        "/api/v1/admin/revocations",
        headers=headers(),
        json={
            "target_type": "unknown",
            "target_id": "invalid",
            "reason": "Test",
        },
    )

    assert response.status_code == 400

    client.app.state.test_handler.revoke.assert_not_called()


def test_invalid_access_action(client):

    response = client.post(
        f"/api/v1/admin/teams/{uuid4()}/access",
        headers=headers(),
        json={
            "action": "delete",
            "reason": "Test",
        },
    )

    assert response.status_code == 400

    client.app.state.test_handler.change_team_access.assert_not_called()


def test_missing_idempotency_key(client):

    response = client.post(
        "/api/v1/admin/revocations",
        json={
            "target_type": "device",
            "target_id": "a" * 64,
            "reason": "Test",
        },
    )

    assert response.status_code == 422

    client.app.state.test_handler.revoke.assert_not_called()


def test_invalid_idempotency_key(client):

    response = client.post(
        "/api/v1/admin/revocations",
        headers={
            "Idempotency-Key": "invalid",
        },
        json={
            "target_type": "device",
            "target_id": "a" * 64,
            "reason": "Test",
        },
    )

    assert response.status_code == 422

    client.app.state.test_handler.revoke.assert_not_called()


def test_invalid_team_id(client):

    response = client.post(
        "/api/v1/admin/teams/invalid/access",
        headers=headers(),
        json={
            "action": "suspend",
            "reason": "Test",
        },
    )

    assert response.status_code == 422

    client.app.state.test_handler.change_team_access.assert_not_called()


def test_authentication_required(client):

    def reject():

        raise APIError(
            "UNAUTHENTICATED",
            "Authentication required",
            401,
        )

    client.app.dependency_overrides[get_current_admin] = reject

    response = client.post(
        "/api/v1/admin/revocations",
        headers=headers(),
        json={
            "target_type": "device",
            "target_id": "a" * 64,
            "reason": "Test",
        },
    )

    assert response.status_code == 401

    client.app.state.test_handler.revoke.assert_not_called()

    client.app.state.test_handler.change_team_access.assert_not_called()
