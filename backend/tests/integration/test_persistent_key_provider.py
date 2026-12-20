import os
import time

from uuid import uuid4

import pytest

from sqlalchemy import select

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.db.session import SessionLocal
from app.models.encrypted_keys import EncryptedPrivateKey

from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
    PersistentEphemeralKeyProvider,
)
from app.crypto.signing_key_provider import (
    SigningKeyUnavailableError,
)
from app.crypto.key_provider import (
    KeyNotFoundError,
    KeyStorageError,
)


@pytest.fixture
def context():

    master_key = os.urandom(32)

    signing = PersistentSigningKeyProvider(
        SessionLocal, master_key
    )

    ephemeral = PersistentEphemeralKeyProvider(
        SessionLocal, master_key
    )

    references = []

    yield master_key, signing, ephemeral, references

    for provider, reference in references:
        provider.delete(reference)


def create_signing(context, purpose="credential"):

    _, signing, _, references = context

    kid = f"test-persistent-{uuid4().hex}"

    reference, public_key = signing.generate(
        kid=kid,
        purpose=purpose,
    )

    references.append((signing, reference))

    return reference, public_key, kid


def create_ephemeral(context):

    _, _, ephemeral, references = context

    private_key = X25519PrivateKey.generate()

    expires = time.time_ns() // 1_000_000 + 300000

    reference = ephemeral.store(private_key, expires)

    references.append((ephemeral, reference))

    return reference, private_key, expires


@pytest.mark.parametrize(
    "purpose",
    ["credential", "revocation", "directory"],
)
def test_signing_key_persistence(context, purpose):

    master_key, _, _, _ = context

    reference, public_key, kid = create_signing(
        context, purpose
    )

    restarted = PersistentSigningKeyProvider(
        SessionLocal, master_key
    )

    recovered = restarted.get(
        reference,
        expected_kid=kid,
        expected_purpose=purpose,
    )

    assert recovered.public_key().public_bytes_raw() == public_key

    message = b"rescuelink-persistence-test"

    signature = recovered.sign(message)

    recovered.public_key().verify(signature, message)


def test_signing_wrong_master_key(context):

    reference, _, kid = create_signing(context)

    wrong = PersistentSigningKeyProvider(
        SessionLocal, os.urandom(32)
    )

    with pytest.raises(SigningKeyUnavailableError):
        wrong.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )


def test_wrong_signing_purpose(context):

    _, signing, _, _ = context

    reference, _, kid = create_signing(context)

    with pytest.raises(SigningKeyUnavailableError):
        signing.get(
            reference,
            expected_kid=kid,
            expected_purpose="directory",
        )


def test_wrong_signing_kid(context):

    _, signing, _, _ = context

    reference, _, _ = create_signing(context)

    with pytest.raises(SigningKeyUnavailableError):
        signing.get(
            reference,
            expected_kid="wrong-kid",
            expected_purpose="credential",
        )


def test_duplicate_signing_kid(context):

    _, signing, _, _ = context

    _, _, kid = create_signing(context)

    with pytest.raises(ValueError):
        signing.generate(
            kid=kid,
            purpose="credential",
        )


def test_signing_key_deleted(context):

    _, signing, _, _ = context

    reference, _, kid = create_signing(context)

    signing.delete(reference)

    with pytest.raises(SigningKeyUnavailableError):
        signing.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )


def test_no_plaintext_private_key(context):

    _, signing, _, _ = context

    reference, _, kid = create_signing(context)

    raw = signing.get(
        reference,
        expected_kid=kid,
        expected_purpose="credential",
    ).private_bytes_raw()

    with SessionLocal() as db:

        row = db.get(EncryptedPrivateKey, reference)

        assert len(row.ciphertext) == 48
        assert len(row.nonce) == 12
        assert raw not in row.ciphertext


def test_ephemeral_key_persistence(context):

    master_key, _, _, _ = context

    reference, original, _ = create_ephemeral(context)

    restarted = PersistentEphemeralKeyProvider(
        SessionLocal, master_key
    )

    recovered = restarted.get(reference)

    peer = X25519PrivateKey.generate()

    assert recovered.exchange(
        peer.public_key()
    ) == original.exchange(peer.public_key())


def test_ephemeral_wrong_master_key(context):

    reference, _, _ = create_ephemeral(context)

    wrong = PersistentEphemeralKeyProvider(
        SessionLocal, os.urandom(32)
    )

    with pytest.raises(KeyStorageError):
        wrong.get(reference)


def test_ephemeral_expiration(context, monkeypatch):

    _, _, ephemeral, _ = context

    reference, _, expires = create_ephemeral(context)

    monkeypatch.setattr(
        ephemeral,
        "_now_ms",
        lambda: expires,
    )

    with pytest.raises(KeyNotFoundError):
        ephemeral.get(reference)


def test_ephemeral_cleanup(context, monkeypatch):

    _, _, ephemeral, _ = context

    reference, _, expires = create_ephemeral(context)

    monkeypatch.setattr(
        ephemeral,
        "_now_ms",
        lambda: expires,
    )

    assert ephemeral.cleanup_expired() >= 1

    with SessionLocal() as db:
        assert db.get(
            EncryptedPrivateKey, reference
        ) is None


def test_reject_expired_key(context):

    _, _, ephemeral, _ = context

    with pytest.raises(ValueError):
        ephemeral.store(
            X25519PrivateKey.generate(),
            1,
        )


def test_ephemeral_key_deleted(context):

    _, _, ephemeral, _ = context

    reference, _, _ = create_ephemeral(context)

    ephemeral.delete(reference)

    with pytest.raises(KeyNotFoundError):
        ephemeral.get(reference)


def test_provider_type_isolation(context):

    _, signing, ephemeral, _ = context

    reference, _, kid = create_signing(context)

    with pytest.raises(KeyNotFoundError):
        ephemeral.get(reference)

    ephemeral.delete(reference)

    assert signing.get(
        reference,
        expected_kid=kid,
        expected_purpose="credential",
    ) is not None


@pytest.mark.parametrize("field", ["nonce", "ciphertext"])
def test_database_tampering(context, field):

    _, signing, _, _ = context

    reference, _, kid = create_signing(context)

    with SessionLocal.begin() as db:

        row = db.get(EncryptedPrivateKey, reference)

        original = getattr(row, field)

        changed = bytes(
            [original[0] ^ 1]
        ) + original[1:]

        setattr(row, field, changed)

    with pytest.raises(SigningKeyUnavailableError):
        signing.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )
