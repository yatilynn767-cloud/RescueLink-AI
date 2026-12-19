from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.schemas.revocation_request import (
    RevocationValidationError,
    validate_revocation_request,
)

from backend.app.services.issuer_key_revocation import (
    IssuerKeyRevocationService,
    IssuerKeyRevocationError,
    IssuerKeyNotFoundError,
)


@pytest.fixture
def payload():

    return {
        "target_type": "issuer_key",
        "target_id": "test-credential-01",
        "reason": "Signing key compromised",
    }


@pytest.fixture
def context():

    db = MagicMock()

    service = IssuerKeyRevocationService(db)

    service.repository = MagicMock()

    issuer_key = SimpleNamespace(
        kid="test-credential-01",
        purpose="credential",
        key_status="active",
        public_key=b"\x01" * 32,
        private_key_reference="test-reference",
    )

    authorize_global_admin = MagicMock()

    return (
        db,
        service,
        issuer_key,
        authorize_global_admin,
    )


def test_valid_request(payload):

    result = validate_revocation_request(payload)

    assert result.target_type == "issuer_key"

    assert result.target_id == "test-credential-01"


@pytest.mark.parametrize(
    "kid",
    [
        "",
        "invalid key",
        "key\nname",
        "a" * 129,
        None,
    ],
)
def test_invalid_kid(
    payload,
    kid,
):

    payload["target_id"] = kid

    with pytest.raises(RevocationValidationError):

        validate_revocation_request(payload)


@pytest.mark.parametrize(
    "purpose",
    [
        "credential",
        "revocation",
        "directory",
    ],
)
def test_revoke_operational_key(
    context,
    payload,
    purpose,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    issuer_key.purpose = purpose

    issuer_key.kid = f"test-{purpose}-01"

    payload["target_id"] = issuer_key.kid

    admin_id = uuid4()

    db.scalar.side_effect = [
        issuer_key,
        None,
    ]

    result = service.revoke_issuer_key(
        admin_id=admin_id,
        payload=payload,
        authorize_global_admin=authorize,
    )

    assert result.target_type == "issuer_key"

    assert result.issuer_kid == issuer_key.kid

    assert result.admin_id == admin_id

    assert result.credential_id is None

    assert result.device_id is None

    assert result.team_id is None

    assert issuer_key.key_status == "revoked"

    assert issuer_key.public_key == b"\x01" * 32

    assert issuer_key.private_key_reference == "test-reference"

    authorize.assert_called_once_with()

    service.repository.add_revocation.assert_called_once_with(result)

    db.flush.assert_called_once()

    db.commit.assert_not_called()


def test_revoke_retired_key(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    issuer_key.key_status = "retired"

    db.scalar.side_effect = [
        issuer_key,
        None,
    ]

    result = service.revoke_issuer_key(
        admin_id=uuid4(),
        payload=payload,
        authorize_global_admin=authorize,
    )

    assert issuer_key.key_status == "revoked"

    assert result.issuer_kid == issuer_key.kid


def test_unknown_issuer_key(
    context,
    payload,
):

    db, service, _, authorize = context

    db.scalar.return_value = None

    with pytest.raises(IssuerKeyNotFoundError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )

    service.repository.add_revocation.assert_not_called()


def test_unauthorized_admin(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    authorize.side_effect = PermissionError("Global administrator required")

    with pytest.raises(PermissionError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )

    db.scalar.assert_not_called()

    assert issuer_key.key_status == "active"

    service.repository.add_revocation.assert_not_called()


def test_duplicate_revocation(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    issuer_key.key_status = "revoked"

    existing = SimpleNamespace(
        revocation_id=uuid4(),
        issuer_kid=issuer_key.kid,
    )

    db.scalar.side_effect = [
        issuer_key,
        existing,
    ]

    result = service.revoke_issuer_key(
        admin_id=uuid4(),
        payload=payload,
        authorize_global_admin=authorize,
    )

    assert result is existing

    authorize.assert_called_once_with()

    service.repository.add_revocation.assert_not_called()


def test_root_key_not_supported(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    issuer_key.purpose = "root"

    db.scalar.return_value = issuer_key

    with pytest.raises(IssuerKeyRevocationError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )

    assert issuer_key.key_status == "active"

    service.repository.add_revocation.assert_not_called()


def test_wrong_target_type(
    context,
    payload,
):

    db, service, _, authorize = context

    payload["target_type"] = "device"

    payload["target_id"] = "a" * 64

    with pytest.raises(IssuerKeyRevocationError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )

    db.scalar.assert_not_called()


def test_invalid_admin_id(
    context,
    payload,
):

    db, service, _, authorize = context

    with pytest.raises(IssuerKeyRevocationError):

        service.revoke_issuer_key(
            admin_id="invalid-admin",
            payload=payload,
            authorize_global_admin=authorize,
        )

    db.scalar.assert_not_called()


def test_revoked_key_without_record(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    issuer_key.key_status = "revoked"

    db.scalar.side_effect = [
        issuer_key,
        None,
    ]

    with pytest.raises(IssuerKeyRevocationError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )

    service.repository.add_revocation.assert_not_called()


def test_active_key_with_revocation_record(
    context,
    payload,
):

    (
        db,
        service,
        issuer_key,
        authorize,
    ) = context

    db.scalar.side_effect = [
        issuer_key,
        SimpleNamespace(revocation_id=uuid4()),
    ]

    with pytest.raises(IssuerKeyRevocationError):

        service.revoke_issuer_key(
            admin_id=uuid4(),
            payload=payload,
            authorize_global_admin=authorize,
        )


def test_revoked_key_by_status(context):

    db, service, issuer_key, _ = context

    issuer_key.key_status = "revoked"

    db.scalar.return_value = issuer_key

    assert service.is_issuer_key_revoked(issuer_key.kid) is True


def test_revoked_key_by_record(context):

    db, service, issuer_key, _ = context

    db.scalar.side_effect = [
        issuer_key,
        SimpleNamespace(revocation_id=uuid4()),
    ]

    assert service.is_issuer_key_revoked(issuer_key.kid) is True


def test_active_key_not_revoked(context):

    db, service, issuer_key, _ = context

    db.scalar.side_effect = [
        issuer_key,
        None,
    ]

    assert service.is_issuer_key_revoked(issuer_key.kid) is False


def test_unknown_key_status(context):

    db, service, _, _ = context

    db.scalar.side_effect = [
        None,
        None,
    ]

    assert service.is_issuer_key_revoked("unknown-key") is False


def test_invalid_status_check_kid(context):

    db, service, _, _ = context

    with pytest.raises(RevocationValidationError):

        service.is_issuer_key_revoked("invalid key")

    db.scalar.assert_not_called()
