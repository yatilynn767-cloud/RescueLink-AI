from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.identity import (
    derive_device_id,
)

from backend.app.crypto.jws import (
    CREDENTIAL_TYPE,
    verify_compact_jws,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.models.credentials import (
    IssuerKey,
)

from backend.app.services.credential_signing import (
    CredentialSigningError,
    create_signed_credential,
)


@pytest.fixture
def credential_context():

    now = datetime.now(timezone.utc)

    provider = InMemorySigningKeyProvider()

    kid = "test-credential-security"

    reference, public_key = provider.generate(
        kid=kid,
        purpose="credential",
    )

    issuer_key = IssuerKey(
        kid=kid,
        purpose="credential",
        public_key=public_key,
        private_key_reference=reference,
        key_status="active",
        not_before=now - timedelta(days=1),
        expires_at=now + timedelta(days=30),
        created_at=now,
    )

    signing_public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    exchange_public_key = X25519PrivateKey.generate().public_key().public_bytes_raw()

    device_id = derive_device_id(
        signing_public_key,
        exchange_public_key,
    )

    return {
        "team_id": uuid4(),
        "organization_name": "Test Rescue Team",
        "device_id": device_id,
        "signing_public_key": signing_public_key,
        "exchange_public_key": exchange_public_key,
        "coverage_township_ids": ("TEST-TOWNSHIP-01",),
        "issuer_key": issuer_key,
        "key_provider": provider,
        "now": now,
    }


def test_valid_credential(credential_context):

    result = create_signed_credential(**credential_context)

    assert result.credential_id is not None
    assert result.credential_jws
    assert result.claims["schema_version"] == 1

    assert result.claims["issuer"] == "rescuelink-authority"


def test_credential_signature(credential_context):

    result = create_signed_credential(**credential_context)

    issuer = credential_context["issuer_key"]

    trusted_keys = {issuer.kid: Ed25519PublicKey.from_public_bytes(issuer.public_key)}

    claims = verify_compact_jws(
        result.credential_jws,
        trusted_keys,
        expected_type=CREDENTIAL_TYPE,
    )

    assert claims == result.claims


def test_invalid_device_fingerprint(
    credential_context,
):

    credential_context["device_id"] = "0" * 64

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_expired_issuer(credential_context):

    issuer = credential_context["issuer_key"]

    issuer.expires_at = credential_context["now"] - timedelta(seconds=1)

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_retired_issuer(credential_context):

    credential_context["issuer_key"].key_status = "retired"

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_revoked_issuer(credential_context):

    credential_context["issuer_key"].key_status = "revoked"

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_wrong_issuer_purpose(
    credential_context,
):

    credential_context["issuer_key"].purpose = "directory"

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_issuer_key_mismatch(
    credential_context,
):

    credential_context["issuer_key"].public_key = (
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )

    with pytest.raises(CredentialSigningError):

        create_signed_credential(**credential_context)


def test_maximum_credential_lifetime(
    credential_context,
):

    result = create_signed_credential(**credential_context)

    lifetime = result.expires_at - result.issued_at

    assert lifetime > timedelta(0)

    assert lifetime <= timedelta(days=7)


def test_issuer_expiry_boundary(
    credential_context,
):

    issuer = credential_context["issuer_key"]

    issuer.expires_at = credential_context["now"] + timedelta(days=2)

    result = create_signed_credential(**credential_context)

    assert result.expires_at <= issuer.expires_at


def test_renewal_creates_new_credential_id(
    credential_context,
):

    first = create_signed_credential(**credential_context)

    second = create_signed_credential(**credential_context)

    assert first.credential_id != second.credential_id


def test_renewal_preserves_device_id(
    credential_context,
):

    first = create_signed_credential(**credential_context)

    second = create_signed_credential(**credential_context)

    assert first.claims["device_id"] == second.claims["device_id"]

    assert first.claims["device_public_keys"] == second.claims["device_public_keys"]


def test_exact_permissions(
    credential_context,
):

    result = create_signed_credential(**credential_context)

    expected = {
        "sos:receive",
        "sos:acknowledge",
        "sos:on_the_way",
        "sos:rescued",
    }

    permissions = result.claims["permissions"]

    assert set(permissions) == expected

    assert len(permissions) == len(expected)


def test_burmese_organization_name(
    credential_context,
):

    name = "မြန်မာ ကယ်ဆယ်ရေးအဖွဲ့"

    credential_context["organization_name"] = name

    result = create_signed_credential(**credential_context)

    issuer = credential_context["issuer_key"]

    trusted_keys = {issuer.kid: Ed25519PublicKey.from_public_bytes(issuer.public_key)}

    claims = verify_compact_jws(
        result.credential_jws,
        trusted_keys,
        expected_type=CREDENTIAL_TYPE,
    )

    assert claims["organization_name"] == name


def test_duplicate_coverage_removed(
    credential_context,
):

    credential_context["coverage_township_ids"] = (
        "TEST-TOWNSHIP-02",
        "TEST-TOWNSHIP-01",
        "TEST-TOWNSHIP-01",
    )

    result = create_signed_credential(**credential_context)

    assert result.claims["coverage_township_ids"] == [
        "TEST-TOWNSHIP-01",
        "TEST-TOWNSHIP-02",
    ]
