from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.schemas.revocation_request import (
    RevocationTarget,
    RevocationValidationError,
    validate_revocation_request,
)

from backend.app.services.credential_revocation import (
    CredentialRevocationService,
    CredentialRevocationError,
    CredentialNotFoundError,
)


@pytest.fixture
def payload():

    return {
        "target_type": "credential",
        "target_id": str(uuid4()),
        "reason": "Credential revoked for testing",
    }


@pytest.fixture
def context():

    db = MagicMock()

    service = CredentialRevocationService(db)

    service.repository = MagicMock()

    credential = SimpleNamespace(
        credential_id=uuid4(),
        device_id="a" * 64,
    )

    device = SimpleNamespace(
        device_id=credential.device_id,
        team_id=uuid4(),
    )

    authorize_team = MagicMock()

    return (
        db,
        service,
        credential,
        device,
        authorize_team,
    )


def test_valid_request(payload):

    result = validate_revocation_request(payload)

    assert result.target_type == RevocationTarget.CREDENTIAL

    assert result.target_id == payload["target_id"]


@pytest.mark.parametrize(
    "target_type",
    ["unknown", "", None, 123],
)
def test_invalid_target_type(
    payload,
    target_type,
):

    payload["target_type"] = target_type

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


@pytest.mark.parametrize(
    "target_id",
    ["", "invalid", "123", None],
)
def test_invalid_credential_id(
    payload,
    target_id,
):

    payload["target_id"] = target_id

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


@pytest.mark.parametrize(
    "reason",
    [
        "",
        "   ",
        None,
        123,
        "a" * 2001,
        "invalid\x00reason",
    ],
)
def test_invalid_reason(
    payload,
    reason,
):

    payload["reason"] = reason

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


def test_missing_field(payload):

    del payload["reason"]

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


def test_extra_field(payload):

    payload["admin_id"] = str(uuid4())

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


def test_revoke_credential(
    context,
    payload,
):

    (
        db,
        service,
        credential,
        device,
        authorize_team,
    ) = context

    admin_id = uuid4()

    payload["target_id"] = str(credential.credential_id)

    db.scalar.side_effect = [
        credential,
        device,
        None,
    ]

    result = service.revoke_credential(
        admin_id=admin_id,
        payload=payload,
        authorize_team=authorize_team,
    )

    assert result.target_type == "credential"

    assert result.credential_id == credential.credential_id

    assert result.admin_id == admin_id

    assert result.device_id is None

    assert result.issuer_kid is None

    assert result.team_id is None

    authorize_team.assert_called_once_with(device.team_id)

    service.repository.add_revocation.assert_called_once_with(result)

    db.commit.assert_not_called()


def test_credential_not_found(
    context,
    payload,
):

    db, service, _, _, authorize_team = context

    db.scalar.return_value = None

    with pytest.raises(CredentialNotFoundError):

        service.revoke_credential(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    service.repository.add_revocation.assert_not_called()


def test_unauthorized_admin(
    context,
    payload,
):

    (
        db,
        service,
        credential,
        device,
        authorize_team,
    ) = context

    db.scalar.side_effect = [
        credential,
        device,
    ]

    authorize_team.side_effect = PermissionError("Forbidden")

    with pytest.raises(PermissionError):

        service.revoke_credential(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    service.repository.add_revocation.assert_not_called()


def test_duplicate_revocation(
    context,
    payload,
):

    (
        db,
        service,
        credential,
        device,
        authorize_team,
    ) = context

    existing = SimpleNamespace(
        revocation_id=uuid4(),
        credential_id=credential.credential_id,
    )

    db.scalar.side_effect = [
        credential,
        device,
        existing,
    ]

    result = service.revoke_credential(
        admin_id=uuid4(),
        payload=payload,
        authorize_team=authorize_team,
    )

    assert result is existing

    authorize_team.assert_called_once_with(device.team_id)

    service.repository.add_revocation.assert_not_called()


def test_wrong_target_type(
    context,
    payload,
):

    db, service, _, _, authorize_team = context

    payload["target_type"] = "device"

    payload["target_id"] = "a" * 64

    with pytest.raises(CredentialRevocationError):

        service.revoke_credential(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    db.scalar.assert_not_called()


def test_revoked_credential(context):

    db, service, _, _, _ = context

    db.scalar.return_value = SimpleNamespace(revocation_id=uuid4())

    assert (
        service.is_credential_revoked(
            uuid4(),
            now=datetime.now(timezone.utc),
        )
        is True
    )


def test_non_revoked_credential(context):

    db, service, _, _, _ = context

    db.scalar.return_value = None

    assert service.is_credential_revoked(uuid4()) is False
