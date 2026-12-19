from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core import workflow_guard
from app.api.dependencies import AdminPrincipal, get_current_admin


@pytest.mark.parametrize("path,payload,secret", [
    ("/api/v1/auth/admin/login", {"email": "bad", "password": {"secret": "PRIVATE_PASSWORD_MARKER"}}, "PRIVATE_PASSWORD_MARKER"),
    ("/api/v1/auth/refresh", {"refresh_token": "PRIVATE_TOKEN_MARKER"}, "PRIVATE_TOKEN_MARKER"),
])
def test_validation_does_not_echo_secrets(path, payload, secret):
    with TestClient(app) as client:
        response = client.post(path, json=payload)
    assert response.status_code == 422
    assert secret not in response.text
    assert response.json() == {"detail": [{"type": "validation_error", "loc": [], "msg": "Invalid request data"}]}


@pytest.mark.parametrize("path,payload", [
    ("/api/v1/team-applications", {"organization_name": "Test", "requested_township_ids": ["TEST"], "person_in_charge": {"name": "Test", "email": "test@example.com", "phone": "09000000000"}}),
    (f"/api/v1/admin/team-applications/{uuid4()}/decision", {"decision": "rejected", "approved_township_ids": [], "reason": "Test"}),
    (f"/api/v1/admin/teams/{uuid4()}/members", {"email": "test@example.com", "display_name": "Test", "password": "TestPassword123!", "role": "member"}),
])
def test_production_routes_blocked(monkeypatch, path, payload):
    monkeypatch.setattr(workflow_guard, "get_settings", lambda: SimpleNamespace(app_env="production"))
    app.dependency_overrides[get_current_admin] = lambda: AdminPrincipal(admin_id=uuid4(), role="super_admin")
    try:
        with TestClient(app) as client:
            response = client.post(path, json=payload, headers={"Idempotency-Key": str(uuid4())})
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "WORKFLOW_UNAVAILABLE"
    finally:
        app.dependency_overrides.pop(get_current_admin, None)
