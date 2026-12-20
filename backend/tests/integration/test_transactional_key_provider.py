import os
import time

from uuid import uuid4

import pytest

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.db.session import SessionLocal
from app.models.encrypted_keys import EncryptedPrivateKey

from app.crypto.provider_binding import (
    bind_key_provider,
    is_transactional_provider,
)
from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
    PersistentEphemeralKeyProvider,
)
from app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
    SigningKeyUnavailableError,
)
from app.crypto.key_provider import KeyNotFoundError


@pytest.fixture
def providers():

    master_key = os.urandom(32)

    return (
        PersistentSigningKeyProvider(
            SessionLocal, master_key
        ),
        PersistentEphemeralKeyProvider(
            SessionLocal, master_key
        ),
    )


def test_memory_provider_unchanged():

    provider = InMemorySigningKeyProvider()

    with SessionLocal() as db:
        bound = bind_key_provider(provider, db)

        assert bound is provider
        assert not is_transactional_provider(bound)


def test_signing_creation_rollback(providers):

    signing, _ = providers

    kid = f"test-atomic-{uuid4().hex}"

    with SessionLocal() as db:

        bound = bind_key_provider(signing, db)

        assert is_transactional_provider(bound)

        reference, _ = bound.generate(
            kid=kid,
            purpose="credential",
        )

        db.rollback()

    with SessionLocal() as db:
        assert db.get(
            EncryptedPrivateKey, reference
        ) is None


def test_signing_creation_commit(providers):

    signing, _ = providers

    kid = f"test-atomic-{uuid4().hex}"

    with SessionLocal() as db:

        bound = bind_key_provider(signing, db)

        reference, public_key = bound.generate(
            kid=kid,
            purpose="credential",
        )

        db.commit()

    try:
        recovered = signing.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )

        assert (
            recovered.public_key().public_bytes_raw()
            == public_key
        )

    finally:
        signing.delete(reference)


def test_signing_delete_rollback(providers):

    signing, _ = providers

    kid = f"test-atomic-{uuid4().hex}"

    reference, public_key = signing.generate(
        kid=kid,
        purpose="credential",
    )

    try:

        with SessionLocal() as db:

            bound = bind_key_provider(signing, db)

            bound.delete(reference)

            db.rollback()

        recovered = signing.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )

        assert (
            recovered.public_key().public_bytes_raw()
            == public_key
        )

    finally:
        signing.delete(reference)


def test_signing_delete_commit(providers):

    signing, _ = providers

    kid = f"test-atomic-{uuid4().hex}"

    reference, _ = signing.generate(
        kid=kid,
        purpose="credential",
    )

    try:

        with SessionLocal() as db:

            bound = bind_key_provider(signing, db)

            bound.delete(reference)

            db.commit()

        with pytest.raises(SigningKeyUnavailableError):
            signing.get(
                reference,
                expected_kid=kid,
                expected_purpose="credential",
            )

    finally:
        signing.delete(reference)


def test_ephemeral_creation_rollback(providers):

    _, ephemeral = providers

    with SessionLocal() as db:

        bound = bind_key_provider(ephemeral, db)

        reference = bound.store(
            X25519PrivateKey.generate(),
            time.time_ns() // 1000000 + 300000,
        )

        db.rollback()

    with pytest.raises(KeyNotFoundError):
        ephemeral.get(reference)


def test_ephemeral_creation_commit(providers):

    _, ephemeral = providers

    original = X25519PrivateKey.generate()

    with SessionLocal() as db:

        bound = bind_key_provider(ephemeral, db)

        reference = bound.store(
            original,
            time.time_ns() // 1000000 + 300000,
        )

        db.commit()

    try:

        recovered = ephemeral.get(reference)

        assert (
            recovered.public_key().public_bytes_raw()
            == original.public_key().public_bytes_raw()
        )

    finally:
        ephemeral.delete(reference)


def test_ephemeral_delete_rollback(providers):

    _, ephemeral = providers

    reference = ephemeral.store(
        X25519PrivateKey.generate(),
        time.time_ns() // 1000000 + 300000,
    )

    try:

        with SessionLocal() as db:

            bound = bind_key_provider(ephemeral, db)

            bound.delete(reference)

            db.rollback()

        assert ephemeral.get(reference) is not None

    finally:
        ephemeral.delete(reference)


def test_ephemeral_delete_commit(providers):

    _, ephemeral = providers

    reference = ephemeral.store(
        X25519PrivateKey.generate(),
        time.time_ns() // 1000000 + 300000,
    )

    try:

        with SessionLocal() as db:

            bound = bind_key_provider(ephemeral, db)

            bound.delete(reference)

            db.commit()

        with pytest.raises(KeyNotFoundError):
            ephemeral.get(reference)

    finally:
        ephemeral.delete(reference)
