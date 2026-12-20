import os
import time

import pytest

from sqlalchemy import update

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.db.session import SessionLocal
from app.models.encrypted_keys import EncryptedPrivateKey

from app.crypto.key_provider import (
    KeyNotFoundError,
    KeyStorageError,
)

from app.crypto.persistent_key_provider import (
    PersistentEphemeralKeyProvider,
)

from app.crypto.provider_binding import bind_key_provider

from app.api.v1.device_enrollments import (
    map_enrollment_error,
)

from app.services.enrollment_verification import (
    ChallengeExpiredError,
)


@pytest.fixture
def provider_context():
    master = os.urandom(32)

    provider = PersistentEphemeralKeyProvider(
        SessionLocal,
        master,
    )

    private_key = X25519PrivateKey.generate()

    expires = time.time_ns() // 1_000_000 + 300000

    reference = provider.store(
        private_key,
        expires,
    )

    try:
        yield master, provider, reference, expires

    finally:
        provider.delete(reference)


def test_storage_error_is_not_missing_key():
    assert not issubclass(
        KeyStorageError,
        KeyNotFoundError,
    )

    assert not issubclass(
        KeyStorageError,
        ValueError,
    )


def test_wrong_master_is_storage_failure(provider_context):
    master, provider, reference, _ = provider_context

    wrong_master = bytes(
        [master[0] ^ 1]
    ) + master[1:]

    wrong_provider = PersistentEphemeralKeyProvider(
        SessionLocal,
        wrong_master,
    )

    with pytest.raises(KeyStorageError):
        wrong_provider.get(reference)

    assert provider.get(reference) is not None


@pytest.mark.parametrize(
    "field",
    ["nonce", "ciphertext"],
)
def test_ephemeral_tampering_is_storage_failure(
    provider_context,
    field,
):
    _, provider, reference, _ = provider_context

    with SessionLocal.begin() as db:
        row = db.get(
            EncryptedPrivateKey,
            reference,
        )

        original = getattr(row, field)

        changed = bytes(
            [original[0] ^ 1]
        ) + original[1:]

        setattr(row, field, changed)

    with pytest.raises(KeyStorageError):
        provider.get(reference)

    with SessionLocal() as db:
        assert db.get(
            EncryptedPrivateKey,
            reference,
        ) is not None


def test_expiration_remains_missing_key(
    provider_context,
    monkeypatch,
):
    _, provider, reference, expires = provider_context

    monkeypatch.setattr(
        provider,
        "_now_ms",
        lambda: expires,
    )

    with pytest.raises(KeyNotFoundError):
        provider.get(reference)


def test_storage_failure_api_mapping():
    error = map_enrollment_error(
        KeyStorageError("Sensitive internal detail")
    )

    assert error.status_code == 500
    assert error.code == "INTERNAL_ERROR"
    assert error.message == "Enrollment operation failed"


def test_expiration_api_mapping():
    error = map_enrollment_error(
        ChallengeExpiredError("Expired")
    )

    assert error.status_code == 410
    assert error.code == "CHALLENGE_EXPIRED"


def test_bound_store_does_not_cleanup_other_keys(
    provider_context,
):
    _, provider, expired_reference, _ = provider_context

    now = time.time_ns() // 1_000_000

    with SessionLocal.begin() as db:
        db.execute(
            update(EncryptedPrivateKey)
            .where(
                EncryptedPrivateKey.reference
                == expired_reference
            )
            .values(expires_at_ms=now - 1)
        )

    new_reference = None

    try:
        with SessionLocal() as db:
            bound = bind_key_provider(provider, db)

            new_reference = bound.store(
                X25519PrivateKey.generate(),
                now + 300000,
            )

            db.commit()

        with SessionLocal() as db:
            assert db.get(
                EncryptedPrivateKey,
                expired_reference,
            ) is not None

            assert db.get(
                EncryptedPrivateKey,
                new_reference,
            ) is not None

    finally:
        if new_reference:
            provider.delete(new_reference)
