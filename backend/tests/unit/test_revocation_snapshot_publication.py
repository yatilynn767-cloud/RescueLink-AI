from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.jws import (
    REVOCATION_TYPE,
    verify_compact_jws,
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
    TrustedSigningKey,
    TrustedSigningKeyError,
)

from backend.app.services.revocation_snapshot_publication import (
    RevocationSnapshotPublicationService,
    SnapshotPublicationError,
)


@pytest.fixture
def context():

    now = datetime.now(timezone.utc)

    now = now.replace(microsecond=(now.microsecond // 1000) * 1000)

    db = MagicMock()

    private_key = Ed25519PrivateKey.generate()

    root = TrustedRoot(
        kid="test-root-01",
        public_key=(Ed25519PrivateKey.generate().public_key().public_bytes_raw()),
    )

    service = RevocationSnapshotPublicationService(
        db,
        root,
        InMemorySigningKeyProvider(),
    )

    service.repository = MagicMock()

    service.version_service = MagicMock()

    service.version_service.allocate_next_version.return_value = 42

    service.signing_service = MagicMock()

    service.signing_service.select_key.return_value = TrustedSigningKey(
        kid="test-revocation-01",
        purpose="revocation",
        public_key=(private_key.public_key().public_bytes_raw()),
        valid_until_ms=to_unix_ms(now + timedelta(days=3)),
        private_key=private_key,
    )

    # Use the actual claims builder
    # with an empty mocked database.

    db.scalars.return_value.all.return_value = []

    return SimpleNamespace(
        db=db,
        service=service,
        private_key=private_key,
        now=now,
    )


def test_stage_snapshot(context):

    result = context.service.stage_snapshot(now=context.now)

    assert result.snapshot_type == "revocation"

    assert result.version == 42

    assert result.signing_kid == "test-revocation-01"

    assert result.signed_jws.count(".") == 2

    context.service.repository.add_snapshot.assert_called_once_with(result)

    context.db.commit.assert_not_called()


def test_verify_signed_snapshot(context):

    result = context.service.stage_snapshot(now=context.now)

    claims = verify_compact_jws(
        result.signed_jws,
        {
            result.signing_kid: context.private_key.public_key(),
        },
        expected_type=REVOCATION_TYPE,
    )

    assert claims["version"] == 42

    assert claims["schema_version"] == 1

    assert claims["issuer"] == "rescuelink-authority"

    assert claims["revoked_devices"] == []

    assert claims["suspended_teams"] == []


def test_content_hash(context):

    result = context.service.stage_snapshot(now=context.now)

    assert result.content_hash == sha256(result.signed_jws.encode("ascii")).hexdigest()


def test_expiry_limited_by_signing_key(context):

    result = context.service.stage_snapshot(now=context.now)

    assert result.expires_at - result.issued_at == timedelta(days=3)


def test_maximum_seven_day_lifetime(context):

    context.service.signing_service.select_key.return_value = TrustedSigningKey(
        kid="test-revocation-01",
        purpose="revocation",
        public_key=(context.private_key.public_key().public_bytes_raw()),
        valid_until_ms=to_unix_ms(context.now + timedelta(days=30)),
        private_key=context.private_key,
    )

    result = context.service.stage_snapshot(now=context.now)

    assert result.expires_at - result.issued_at == timedelta(days=7)


def test_missing_signing_key(context):

    context.service.signing_service.select_key.side_effect = TrustedSigningKeyError(
        "No eligible key"
    )

    with pytest.raises(TrustedSigningKeyError):

        context.service.stage_snapshot(now=context.now)

    context.service.repository.add_snapshot.assert_not_called()

    context.db.commit.assert_not_called()


def test_expired_signing_key(context):

    context.service.signing_service.select_key.return_value = TrustedSigningKey(
        kid="test-revocation-01",
        purpose="revocation",
        public_key=(context.private_key.public_key().public_bytes_raw()),
        valid_until_ms=to_unix_ms(context.now),
        private_key=context.private_key,
    )

    with pytest.raises(SnapshotPublicationError):

        context.service.stage_snapshot(now=context.now)

    context.service.repository.add_snapshot.assert_not_called()


def test_reject_revoked_signing_key(context):

    context.service.builder = MagicMock()

    context.service.builder.build_claims.return_value = {
        "revoked_issuer_kids": ["test-revocation-01"]
    }

    with pytest.raises(SnapshotPublicationError):

        context.service.stage_snapshot(now=context.now)

    context.service.repository.add_snapshot.assert_not_called()


def test_persistence_failure(context):

    context.service.repository.add_snapshot.side_effect = RuntimeError(
        "Database write failed"
    )

    with pytest.raises(RuntimeError):

        context.service.stage_snapshot(now=context.now)

    context.db.commit.assert_not_called()


def test_publication_lock_order(context):

    context.service.acquire_publication_locks()

    calls = context.service.version_service.acquire_lock.call_args_list

    assert [call.args[0] for call in calls] == [
        "trust",
        "revocation",
    ]
