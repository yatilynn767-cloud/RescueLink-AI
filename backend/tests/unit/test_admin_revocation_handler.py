import json

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.core.errors import APIError

from backend.app.services import (
    admin_revocation_handler as module,
)

from backend.app.services.admin_revocation_handler import (
    AdminRevocationHandler,
)


@pytest.fixture
def context(monkeypatch):

    db = MagicMock()

    handler = AdminRevocationHandler(
        db,
        MagicMock(),
        MagicMock(),
    )

    handler.operations = MagicMock()
    handler.credentials = MagicMock()
    handler.devices = MagicMock()
    handler.issuer_keys = MagicMock()
    handler.teams = MagicMock()

    authorization = MagicMock()

    monkeypatch.setattr(
        module,
        "RevocationAuthorizationService",
        MagicMock(return_value=authorization),
    )

    admin = SimpleNamespace(
        admin_id=uuid4(),
        role="super_admin",
    )

    revocation = SimpleNamespace(
        revocation_id=uuid4(),
        effective_at=datetime.now(timezone.utc),
    )

    handler.credentials.revoke_credential.return_value = revocation

    handler.devices.revoke_device.return_value = revocation

    handler.issuer_keys.revoke_issuer_key.return_value = revocation

    handler.teams.revoke_team.return_value = revocation

    team_id = uuid4()

    handler.teams.change_access.return_value = SimpleNamespace(
        team_id=team_id,
        access_status="suspended",
        effective_at=datetime.now(timezone.utc),
        revoked_credential_count=3,
    )

    def execute(**kwargs):

        kwargs["authorize"]()

        result = kwargs["mutate"]()

        return SimpleNamespace(
            status_code=200,
            body={
                **result,
                "snapshot_version": 43,
            },
        )

    handler.operations.execute.side_effect = execute

    return SimpleNamespace(
        db=db,
        handler=handler,
        authorization=authorization,
        admin=admin,
        revocation=revocation,
        team_id=team_id,
        key=uuid4(),
    )


def revoke(
    context,
    target_type,
    target_id,
):

    return context.handler.revoke(
        admin=context.admin,
        idempotency_key=context.key,
        payload={
            "target_type": target_type,
            "target_id": target_id,
            "reason": "Security review",
        },
    )


def test_revoke_credential(context):

    credential_id = uuid4()

    response = revoke(
        context,
        "credential",
        str(credential_id),
    )

    assert response.status_code == 200

    context.authorization.authorize_credential.assert_called_once_with(credential_id)

    context.handler.credentials.revoke_credential.assert_called_once()


def test_revoke_device(context):

    response = revoke(
        context,
        "device",
        "a" * 64,
    )

    assert response.status_code == 200

    context.authorization.authorize_device.assert_called_once_with("a" * 64)

    context.handler.devices.revoke_device.assert_called_once()


def test_revoke_issuer_key(context):

    response = revoke(
        context,
        "issuer_key",
        "test-issuer-key",
    )

    assert response.status_code == 200

    context.authorization.require_global_admin.assert_called_once()

    context.handler.issuer_keys.revoke_issuer_key.assert_called_once()


def test_revoke_team(context):

    response = revoke(
        context,
        "team",
        str(context.team_id),
    )

    assert response.status_code == 200

    context.authorization.require_global_admin.assert_called_once()

    context.handler.teams.revoke_team.assert_called_once()


def test_revocation_response(context):

    response = revoke(
        context,
        "device",
        "a" * 64,
    )

    body = json.loads(response.body)

    assert body["revocation_id"] == str(context.revocation.revocation_id)

    assert isinstance(
        body["effective_at_ms"],
        int,
    )

    assert body["snapshot_version"] == 43


@pytest.mark.parametrize(
    "action,status",
    [
        ("suspend", "suspended"),
        ("reinstate", "active"),
    ],
)
def test_team_access(
    context,
    action,
    status,
):

    context.handler.teams.change_access.return_value.access_status = status

    response = context.handler.change_team_access(
        admin=context.admin,
        team_id=context.team_id,
        idempotency_key=context.key,
        payload={
            "action": action,
            "reason": "Security review",
        },
    )

    assert response.status_code == 200

    body = json.loads(response.body)

    assert body["access_status"] == status

    assert body["snapshot_version"] == 43

    context.authorization.require_global_admin.assert_called_once()

    context.handler.teams.change_access.assert_called_once()


def test_global_admin_required(context):

    context.authorization.require_global_admin.side_effect = APIError(
        "FORBIDDEN",
        "Super administrator required",
        403,
    )

    with pytest.raises(APIError) as error:

        revoke(
            context,
            "issuer_key",
            "test-issuer-key",
        )

    assert error.value.status_code == 403

    context.handler.issuer_keys.revoke_issuer_key.assert_not_called()


def test_device_scope_required(context):

    context.authorization.authorize_device.side_effect = APIError(
        "FORBIDDEN",
        "Outside administrator scope",
        403,
    )

    with pytest.raises(APIError) as error:

        revoke(
            context,
            "device",
            "a" * 64,
        )

    assert error.value.status_code == 403

    context.handler.devices.revoke_device.assert_not_called()


def test_pending_publication(context):

    context.handler.operations.execute.side_effect = None

    context.handler.operations.execute.return_value = SimpleNamespace(
        status_code=503,
        body={
            "error": {
                "code": "PUBLICATION_PENDING",
            },
        },
    )

    response = revoke(
        context,
        "device",
        "a" * 64,
    )

    assert response.status_code == 503

    body = json.loads(response.body)

    assert body["error"]["code"] == ("PUBLICATION_PENDING")


def test_invalid_target(context):

    with pytest.raises(APIError) as error:

        revoke(
            context,
            "unknown",
            "invalid",
        )

    assert error.value.status_code == 400

    context.handler.operations.execute.assert_not_called()


def test_no_store_header(context):

    response = revoke(
        context,
        "device",
        "a" * 64,
    )

    assert response.headers["Cache-Control"] == "no-store"


def test_idempotency_key_forwarded(context):

    revoke(
        context,
        "device",
        "a" * 64,
    )

    arguments = context.handler.operations.execute.call_args.kwargs

    assert arguments["idempotency_key"] == context.key


def test_handler_does_not_commit(context):

    revoke(
        context,
        "device",
        "a" * 64,
    )

    context.db.commit.assert_not_called()
