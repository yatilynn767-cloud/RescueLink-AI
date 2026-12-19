from datetime import (
    datetime,
    timedelta,
    timezone,
)

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
)

from backend.app.crypto.identity import (
    derive_device_id,
)

from backend.app.crypto.jws import (
    sign_compact_jws,
    CREDENTIAL_TYPE,
)

from backend.app.services.credential_signing import (
    RESCUE_PERMISSIONS,
)

from backend.app.services.directory_credentials import (
    DirectoryCredentialService,
    DirectoryCredentialError,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

NOW = datetime(
    2027,
    1,
    1,
    tzinfo=timezone.utc,
)


@pytest.fixture
def context():

    db = MagicMock()

    service = DirectoryCredentialService(
        db,
        MagicMock(),
    )

    service.repository = MagicMock()

    service.snapshots = MagicMock()

    issuer_private_key = Ed25519PrivateKey.generate()

    issuer_public_key = issuer_private_key.public_key().public_bytes_raw()

    signing_public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    exchange_public_key = X25519PrivateKey.generate().public_key().public_bytes_raw()

    team_id = uuid4()

    credential_id = uuid4()

    device_id = derive_device_id(
        signing_public_key,
        exchange_public_key,
    )

    team = {
        "team_id": str(team_id),
        "organization_name": "Test Rescue Team",
        "coverage_township_ids": [
            "TOWNSHIP-A",
        ],
        "availability": "unknown",
        "availability_reported_at_ms": None,
        "devices": [],
    }

    device = SimpleNamespace(
        device_id=device_id,
        team_id=team_id,
        device_status="active",
        signing_public_key=signing_public_key,
        exchange_public_key=exchange_public_key,
    )

    issuer = SimpleNamespace(
        kid="test-credential",
        purpose="credential",
        key_status="active",
        public_key=issuer_public_key,
        not_before=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=30),
    )

    issued_at = NOW - timedelta(hours=1)

    expires_at = NOW + timedelta(days=5)

    claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "credential_id": str(credential_id),
        "team_id": str(team_id),
        "organization_name": team["organization_name"],
        "device_id": device_id,
        "device_public_keys": {
            "s": b64url_encode(signing_public_key),
            "x": b64url_encode(exchange_public_key),
        },
        "coverage_township_ids": [
            "TOWNSHIP-A",
        ],
        "permissions": list(RESCUE_PERMISSIONS),
        "issued_at_ms": to_unix_ms(issued_at),
        "not_before_ms": to_unix_ms(issued_at),
        "expires_at_ms": to_unix_ms(expires_at),
    }

    token = sign_compact_jws(
        claims,
        issuer_private_key,
        kid=issuer.kid,
        token_type=CREDENTIAL_TYPE,
    )

    credential = SimpleNamespace(
        credential_id=credential_id,
        device_id=device_id,
        issuer_kid=issuer.kid,
        credential_jws=token,
        claims=claims,
        issued_at=issued_at,
        not_before=issued_at,
        expires_at=expires_at,
    )

    trust_claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": to_unix_ms(NOW - timedelta(days=1)),
        "expires_at_ms": to_unix_ms(NOW + timedelta(days=30)),
        "keys": [
            {
                "kid": issuer.kid,
                "purpose": "credential",
                "public_key": b64url_encode(issuer_public_key),
                "not_before_ms": to_unix_ms(issuer.not_before),
                "expires_at_ms": to_unix_ms(issuer.expires_at),
            },
        ],
    }

    service.repository.is_revoked.return_value = False

    service.repository.get_issuer_key.return_value = issuer

    service.repository.get_active_devices.return_value = [device]

    service.repository.get_latest_credential.return_value = credential

    return SimpleNamespace(
        db=db,
        service=service,
        device=device,
        credential=credential,
        issuer=issuer,
        team=team,
        trust_claims=trust_claims,
        issuer_private_key=issuer_private_key,
    )


def verify(context):

    return context.service.verify_device_credential(
        device=context.device,
        credential=context.credential,
        team=context.team,
        trust_claims=context.trust_claims,
        now=NOW,
    )


def test_valid_credential(context):

    assert verify(context) is True


def test_missing_credential(context):

    context.credential = None

    assert verify(context) is False


def test_expired_credential(context):

    context.credential.expires_at = NOW

    assert verify(context) is False


def test_future_credential(context):

    context.credential.not_before = NOW + timedelta(hours=1)

    assert verify(context) is False


def test_revoked_credential(context):

    context.service.repository.is_revoked.return_value = True

    assert verify(context) is False


def test_revoked_device(context):

    context.device.device_status = "revoked"

    assert verify(context) is False


def test_wrong_team(context):

    context.device.team_id = uuid4()

    assert verify(context) is False


def test_wrong_device(context):

    context.credential.device_id = "a" * 64

    assert verify(context) is False


def test_missing_issuer(context):

    context.service.repository.get_issuer_key.return_value = None

    assert verify(context) is False


def test_revoked_issuer(context):

    context.issuer.key_status = "revoked"

    assert verify(context) is False


def test_retired_issuer_with_valid_overlap(context):

    context.issuer.key_status = "retired"

    assert verify(context) is True


def test_wrong_issuer_purpose(context):

    context.issuer.purpose = "directory"

    assert verify(context) is False


def test_expired_issuer(context):

    context.issuer.expires_at = NOW

    assert verify(context) is False


def test_untrusted_issuer(context):

    context.trust_claims["keys"] = []

    assert verify(context) is False


def test_issuer_public_key_mismatch(context):

    context.issuer.public_key = b"x" * 32

    assert verify(context) is False


def test_expired_trust_bundle(context):

    context.trust_claims["expires_at_ms"] = to_unix_ms(NOW)

    assert verify(context) is False


def test_changed_organization_name(context):

    context.team["organization_name"] = "Different Rescue Team"

    assert verify(context) is False


def test_changed_coverage(context):

    context.team["coverage_township_ids"] = ["TOWNSHIP-B"]

    assert verify(context) is False


def test_device_fingerprint_mismatch(context):

    context.device.signing_public_key = (
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )

    assert verify(context) is False


def test_invalid_jws(context):

    context.credential.credential_jws = "invalid.token.value"

    assert verify(context) is False


def test_invalid_signature(context):

    context.credential.credential_jws = sign_compact_jws(
        context.credential.claims,
        Ed25519PrivateKey.generate(),
        kid=context.issuer.kid,
        token_type=CREDENTIAL_TYPE,
    )

    assert verify(context) is False


def test_modified_stored_claims(context):

    context.credential.claims = {
        **context.credential.claims,
        "organization_name": "Modified",
    }

    assert verify(context) is False


def test_unexpected_permission(context):

    claims = {
        **context.credential.claims,
        "permissions": [
            "sos:receive",
            "admin:delete",
        ],
    }

    context.credential.claims = claims

    context.credential.credential_jws = sign_compact_jws(
        claims,
        context.issuer_private_key,
        kid=context.issuer.kid,
        token_type=CREDENTIAL_TYPE,
    )

    assert verify(context) is False


def test_missing_trust_snapshot(context):

    context.service.snapshots.get_latest_snapshot.return_value = None

    with pytest.raises(DirectoryCredentialError):

        context.service.load_verified_trust_bundle(
            now=NOW,
        )


def test_eligible_device_output(context):

    context.service.load_verified_trust_bundle = MagicMock(
        return_value=context.trust_claims
    )

    result = context.service.load_eligible_credentials(
        team=context.team,
        now=NOW,
    )

    assert result == [
        {
            "device_id": context.device.device_id,
            "credential_jws": (context.credential.credential_jws),
        }
    ]


def test_ineligible_device_excluded(context):

    context.service.load_verified_trust_bundle = MagicMock(
        return_value=context.trust_claims
    )

    context.service.repository.is_revoked.return_value = True

    result = context.service.load_eligible_credentials(
        team=context.team,
        now=NOW,
    )

    assert result == []


def test_no_fallback_to_old_credential(context):

    context.service.load_verified_trust_bundle = MagicMock(
        return_value=context.trust_claims
    )

    context.credential.expires_at = NOW

    result = context.service.load_eligible_credentials(
        team=context.team,
        now=NOW,
    )

    assert result == []

    context.service.repository.get_latest_credential.assert_called_once()


def test_no_database_commit(context):

    context.service.load_verified_trust_bundle = MagicMock(
        return_value=context.trust_claims
    )

    context.service.load_eligible_credentials(
        team=context.team,
        now=NOW,
    )

    context.db.commit.assert_not_called()
