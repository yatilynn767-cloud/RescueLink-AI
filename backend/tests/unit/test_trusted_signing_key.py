from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
)

from backend.app.crypto.jws import (
    TRUST_TYPE,
    sign_compact_jws,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

from backend.app.services.trusted_signing_key import (
    TrustedSigningKeyService,
    TrustedSigningKeyError,
)


@pytest.fixture
def context():

    now = datetime.now(timezone.utc)

    db = MagicMock()

    root_private = Ed25519PrivateKey.generate()

    root = TrustedRoot(
        kid="test-root-01",
        public_key=(root_private.public_key().public_bytes_raw()),
    )

    provider = InMemorySigningKeyProvider()

    reference, public_key = provider.generate(
        kid="test-revocation-01",
        purpose="revocation",
    )

    candidate = SimpleNamespace(
        kid="test-revocation-01",
        purpose="revocation",
        key_status="active",
        public_key=public_key,
        private_key_reference=reference,
        not_before=now - timedelta(days=1),
        expires_at=now + timedelta(days=30),
    )

    claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": to_unix_ms(now - timedelta(days=1)),
        "expires_at_ms": to_unix_ms(now + timedelta(days=10)),
        "keys": [
            {
                "kid": candidate.kid,
                "purpose": "revocation",
                "public_key": b64url_encode(public_key),
                "not_before_ms": to_unix_ms(candidate.not_before),
                "expires_at_ms": to_unix_ms(candidate.expires_at),
            }
        ],
    }

    token = sign_compact_jws(
        claims,
        root_private,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    snapshot = SimpleNamespace(
        version=1,
        signed_jws=token,
        content_hash=sha256(token.encode("ascii")).hexdigest(),
    )

    service = TrustedSigningKeyService(
        db,
        root,
        provider,
    )

    service.repository = MagicMock()

    service.repository.get_latest_snapshot.return_value = snapshot

    db.scalars.return_value.all.return_value = [candidate]

    db.scalar.return_value = None

    return SimpleNamespace(
        db=db,
        now=now,
        service=service,
        provider=provider,
        candidate=candidate,
        snapshot=snapshot,
        claims=claims,
    )


def test_select_trusted_key(context):

    result = context.service.select_key(
        purpose="revocation",
        now=context.now,
    )

    assert result.kid == context.candidate.kid

    assert result.purpose == "revocation"

    assert result.public_key == context.candidate.public_key

    assert result.valid_until_ms == context.claims["expires_at_ms"]

    context.db.commit.assert_not_called()


def test_missing_trust_bundle(context):

    context.service.repository.get_latest_snapshot.return_value = None

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_invalid_content_hash(context):

    context.snapshot.content_hash = "0" * 64

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_version_mismatch(context):

    context.snapshot.version = 2

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_revoked_key(context):

    context.db.scalar.return_value = SimpleNamespace()

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_public_key_mismatch(context):

    context.candidate.public_key = (
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_private_key_unavailable(context):

    context.provider.delete(context.candidate.private_key_reference)

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_unknown_key(context):

    context.candidate.kid = "unknown-key"

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


def test_wrong_key_purpose(context):

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="directory",
            now=context.now,
        )


def test_no_active_keys(context):

    context.db.scalars.return_value.all.return_value = []

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose="revocation",
            now=context.now,
        )


@pytest.mark.parametrize(
    "purpose",
    ["root", "unknown", ""],
)
def test_invalid_purpose(
    context,
    purpose,
):

    with pytest.raises(TrustedSigningKeyError):

        context.service.select_key(
            purpose=purpose,
            now=context.now,
        )
