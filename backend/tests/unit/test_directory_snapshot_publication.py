import hashlib

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.jws import (
    DIRECTORY_TYPE,
    verify_compact_jws,
)

from backend.app.services.directory_snapshot_publication import (
    DirectorySnapshotPublicationService,
    DirectoryPublicationError,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)


@pytest.fixture
def context():

    now = datetime.now(timezone.utc)

    now = now.replace(microsecond=(now.microsecond // 1000) * 1000)

    db = MagicMock()

    service = DirectorySnapshotPublicationService(
        db,
        MagicMock(),
        MagicMock(),
    )

    service.repository = MagicMock()
    service.versions = MagicMock()
    service.builder = MagicMock()
    service.signing_service = MagicMock()

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key()

    signing_key = SimpleNamespace(
        kid="test-directory",
        purpose="directory",
        private_key=private_key,
        public_key=public_key.public_bytes_raw(),
        valid_until_ms=to_unix_ms(now + timedelta(days=30)),
    )

    service.versions.allocate_next_version.return_value = 42

    service.signing_service.select_key.return_value = signing_key

    claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 42,
        "issued_at_ms": to_unix_ms(now),
        "expires_at_ms": to_unix_ms(now + timedelta(hours=24)),
        "boundary_dataset_version": "test-v1",
        "teams": [],
    }

    service.builder.build_claims.return_value = claims

    return SimpleNamespace(
        now=now,
        db=db,
        service=service,
        signing_key=signing_key,
        public_key=public_key,
        claims=claims,
    )


def stage(context):

    return context.service.stage_snapshot(now=context.now)


def test_valid_snapshot(context):

    snapshot = stage(context)

    assert snapshot.snapshot_type == "directory"

    assert snapshot.version == 42


def test_correct_signing_key_purpose(context):

    stage(context)

    context.service.signing_service.select_key.assert_called_once_with(
        purpose="directory",
        now=context.now,
    )


def test_snapshot_signing_kid(context):

    snapshot = stage(context)

    assert snapshot.signing_kid == "test-directory"


def test_signature_verification(context):

    snapshot = stage(context)

    claims = verify_compact_jws(
        snapshot.signed_jws,
        {
            "test-directory": context.public_key,
        },
        expected_type=DIRECTORY_TYPE,
    )

    assert claims == context.claims


def test_content_hash(context):

    snapshot = stage(context)

    assert (
        snapshot.content_hash
        == hashlib.sha256(snapshot.signed_jws.encode("ascii")).hexdigest()
    )


def test_snapshot_persisted(context):

    snapshot = stage(context)

    context.service.repository.add_snapshot.assert_called_once_with(snapshot)


def test_lock_order(context):

    stage(context)

    calls = context.service.versions.acquire_lock.call_args_list

    assert [call.args[0] for call in calls] == [
        "trust",
        "revocation",
        "directory",
    ]


def test_version_allocation(context):

    stage(context)

    context.service.versions.allocate_next_version.assert_called_once_with("directory")


def test_expired_signing_key(context):

    context.signing_key.valid_until_ms = to_unix_ms(context.now)

    with pytest.raises(DirectoryPublicationError):

        stage(context)


def test_expiry_exceeds_signing_key(context):

    context.signing_key.valid_until_ms = to_unix_ms(context.now + timedelta(hours=1))

    with pytest.raises(DirectoryPublicationError):

        stage(context)


def test_key_limits_builder_lifetime(context):

    context.signing_key.valid_until_ms = to_unix_ms(context.now + timedelta(hours=1))

    context.claims["expires_at_ms"] = context.signing_key.valid_until_ms

    stage(context)

    context.service.builder.build_claims.assert_called_once_with(
        version=42,
        now=context.now,
        lifetime=timedelta(hours=1),
    )


def test_wrong_version_rejected(context):

    context.claims["version"] = 43

    with pytest.raises(DirectoryPublicationError):

        stage(context)


def test_wrong_issue_time_rejected(context):

    context.claims["issued_at_ms"] -= 1000

    with pytest.raises(DirectoryPublicationError):

        stage(context)


def test_invalid_time_rejected(context):

    with pytest.raises(DirectoryPublicationError):

        context.service.stage_snapshot(now=context.now.replace(tzinfo=None))


def test_signing_failure_prevents_persistence(context):

    context.service.signing_service.select_key.side_effect = ValueError(
        "Signing key unavailable"
    )

    with pytest.raises(ValueError):

        stage(context)

    context.service.repository.add_snapshot.assert_not_called()


def test_stage_does_not_commit(context):

    stage(context)

    context.db.commit.assert_not_called()


def test_publish_commits(context):

    context.service.stage_snapshot = MagicMock(return_value=SimpleNamespace(version=42))

    result = context.service.publish_snapshot()

    assert result == 42

    context.db.commit.assert_called_once()


def test_publish_failure_rolls_back(context):

    context.service.stage_snapshot = MagicMock(
        side_effect=ValueError("Publication failed")
    )

    with pytest.raises(ValueError):

        context.service.publish_snapshot()

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()


def test_commit_failure_rolls_back(context):

    context.service.stage_snapshot = MagicMock(return_value=SimpleNamespace(version=42))

    context.db.commit.side_effect = RuntimeError("Database failure")

    with pytest.raises(RuntimeError):

        context.service.publish_snapshot()

    context.db.rollback.assert_called_once()
