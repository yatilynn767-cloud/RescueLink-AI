from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.schemas.revocation_request import (
    RevocationValidationError,
    validate_revocation_request,
)

from backend.app.services.device_revocation import (
    DeviceRevocationService,
    DeviceRevocationError,
    DeviceNotFoundError,
)


@pytest.fixture
def payload():

    return {
        "target_type": "device",
        "target_id": "a" * 64,
        "reason": "Device reported lost",
    }


@pytest.fixture
def context():

    db = MagicMock()

    service = DeviceRevocationService(db)

    service.repository = MagicMock()

    device = SimpleNamespace(
        device_id="a" * 64,
        team_id=uuid4(),
        member_id=uuid4(),
        device_status="active",
        updated_at=datetime.now(timezone.utc),
    )

    authorize_team = MagicMock()

    return (
        db,
        service,
        device,
        authorize_team,
    )


def test_valid_device_request(payload):

    result = validate_revocation_request(payload)

    assert result.target_type == "device"

    assert result.target_id == "a" * 64


@pytest.mark.parametrize(
    "device_id",
    [
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        None,
    ],
)
def test_invalid_device_id(
    payload,
    device_id,
):

    payload["target_id"] = device_id

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


def test_revoke_device(
    context,
    payload,
):

    (
        db,
        service,
        device,
        authorize_team,
    ) = context

    admin_id = uuid4()

    db.scalar.side_effect = [
        device,
        None,
    ]

    result = service.revoke_device(
        admin_id=admin_id,
        payload=payload,
        authorize_team=authorize_team,
    )

    assert result.target_type == "device"

    assert result.device_id == device.device_id

    assert result.admin_id == admin_id

    assert result.credential_id is None

    assert result.issuer_kid is None

    assert result.team_id is None

    assert device.device_status == "revoked"

    assert device.updated_at == result.effective_at

    authorize_team.assert_called_once_with(device.team_id)

    service.repository.add_revocation.assert_called_once_with(result)

    db.flush.assert_called_once()

    db.commit.assert_not_called()


def test_device_not_found(
    context,
    payload,
):

    db, service, _, authorize_team = context

    db.scalar.return_value = None

    with pytest.raises(DeviceNotFoundError):

        service.revoke_device(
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
        device,
        authorize_team,
    ) = context

    db.scalar.return_value = device

    authorize_team.side_effect = PermissionError("Forbidden")

    with pytest.raises(PermissionError):

        service.revoke_device(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    assert device.device_status == "active"

    service.repository.add_revocation.assert_not_called()


def test_duplicate_revocation(
    context,
    payload,
):

    (
        db,
        service,
        device,
        authorize_team,
    ) = context

    device.device_status = "revoked"

    existing = SimpleNamespace(
        revocation_id=uuid4(),
        device_id=device.device_id,
    )

    db.scalar.side_effect = [
        device,
        existing,
    ]

    result = service.revoke_device(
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

    db, service, _, authorize_team = context

    payload["target_type"] = "credential"

    payload["target_id"] = str(uuid4())

    with pytest.raises(DeviceRevocationError):

        service.revoke_device(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    db.scalar.assert_not_called()


def test_invalid_admin_id(
    context,
    payload,
):

    db, service, _, authorize_team = context

    with pytest.raises(DeviceRevocationError):

        service.revoke_device(
            admin_id="invalid-admin",
            payload=payload,
            authorize_team=authorize_team,
        )

    db.scalar.assert_not_called()


def test_revoked_status_without_record(
    context,
    payload,
):

    (
        db,
        service,
        device,
        authorize_team,
    ) = context

    device.device_status = "revoked"

    db.scalar.side_effect = [
        device,
        None,
    ]

    with pytest.raises(DeviceRevocationError):

        service.revoke_device(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )

    service.repository.add_revocation.assert_not_called()


def test_revocation_record_with_active_device(
    context,
    payload,
):

    (
        db,
        service,
        device,
        authorize_team,
    ) = context

    existing = SimpleNamespace(revocation_id=uuid4())

    db.scalar.side_effect = [
        device,
        existing,
    ]

    with pytest.raises(DeviceRevocationError):

        service.revoke_device(
            admin_id=uuid4(),
            payload=payload,
            authorize_team=authorize_team,
        )


def test_device_revoked_by_status(context):

    db, service, device, _ = context

    device.device_status = "revoked"

    db.scalar.return_value = device

    assert service.is_device_revoked(device.device_id) is True


def test_device_revoked_by_record(context):

    db, service, device, _ = context

    existing = SimpleNamespace(revocation_id=uuid4())

    db.scalar.side_effect = [
        device,
        existing,
    ]

    assert service.is_device_revoked(device.device_id) is True


def test_active_device(context):

    db, service, device, _ = context

    db.scalar.side_effect = [
        device,
        None,
    ]

    assert service.is_device_revoked(device.device_id) is False


def test_unknown_device(context):

    db, service, _, _ = context

    db.scalar.side_effect = [
        None,
        None,
    ]

    assert service.is_device_revoked("b" * 64) is False


def test_invalid_status_check_id(context):

    db, service, _, _ = context

    with pytest.raises(RevocationValidationError):

        service.is_device_revoked("invalid")

    db.scalar.assert_not_called()
