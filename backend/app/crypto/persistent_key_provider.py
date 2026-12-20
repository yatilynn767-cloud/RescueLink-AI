import time

from uuid import uuid4

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.crypto.key_encryption import (
    KeyEncryptionService,
    KeyEncryptionError,
    EncryptedKeyMaterial,
    build_key_aad,
)
from app.crypto.key_provider import (
    KeyNotFoundError,
    KeyStorageError,
)
from app.crypto.transactional_key_store import (
    TransactionalKeySessionFactory,
)
from app.crypto.signing_key_provider import (
    SigningKeyUnavailableError,
    VALID_KEY_PURPOSES,
)
from app.models.encrypted_keys import EncryptedPrivateKey


class EncryptedKeyStore:

    def __init__(self, session_factory, master_key: bytes):
        self.session_factory = session_factory
        self.encryption = KeyEncryptionService(master_key)

    @staticmethod
    def _aad(row):
        return build_key_aad(
            reference=row.reference,
            key_type=row.key_type,
            kid=row.kid,
            purpose=row.purpose,
            expires_at_ms=row.expires_at_ms,
            encryption_version=row.encryption_version,
        )

    def store(
        self,
        *,
        reference,
        key_type,
        private_key,
        kid=None,
        purpose=None,
        expires_at_ms=None,
    ):
        row = EncryptedPrivateKey(
            reference=reference,
            key_type=key_type,
            kid=kid,
            purpose=purpose,
            expires_at_ms=expires_at_ms,
            encryption_version=1,
        )

        material = self.encryption.encrypt(
            private_key,
            aad=self._aad(row),
        )

        row.nonce = material.nonce
        row.ciphertext = material.ciphertext

        with self.session_factory.begin() as db:
            db.add(row)

    def load(self, reference):
        with self.session_factory() as db:
            row = db.get(EncryptedPrivateKey, reference)

            if row is not None:
                db.expunge(row)

            return row

    def decrypt(self, row):
        material = EncryptedKeyMaterial(
            nonce=row.nonce,
            ciphertext=row.ciphertext,
            encryption_version=row.encryption_version,
        )

        return self.encryption.decrypt(
            material,
            aad=self._aad(row),
        )

    def delete(self, reference, key_type):
        with self.session_factory.begin() as db:
            db.execute(
                delete(EncryptedPrivateKey).where(
                    EncryptedPrivateKey.reference == reference,
                    EncryptedPrivateKey.key_type == key_type,
                )
            )

    def cleanup_expired(self, now_ms):
        with self.session_factory.begin() as db:
            result = db.execute(
                delete(EncryptedPrivateKey).where(
                    EncryptedPrivateKey.key_type == "ephemeral",
                    EncryptedPrivateKey.expires_at_ms <= now_ms,
                )
            )

            return result.rowcount


class PersistentSigningKeyProvider:

    def __init__(self, session_factory, master_key):
        self.store_backend = EncryptedKeyStore(
            session_factory,
            master_key,
        )

    def generate(self, *, kid, purpose):

        if not isinstance(kid, str) or not kid:
            raise ValueError("Invalid key ID")

        if purpose not in VALID_KEY_PURPOSES:
            raise ValueError("Invalid key purpose")

        private_key = Ed25519PrivateKey.generate()
        reference = f"signing:{uuid4()}"

        try:
            self.store_backend.store(
                reference=reference,
                key_type="signing",
                private_key=private_key.private_bytes_raw(),
                kid=kid,
                purpose=purpose,
            )
        except IntegrityError:
            raise ValueError("Duplicate or invalid signing key") from None

        return (
            reference,
            private_key.public_key().public_bytes_raw(),
        )

    def get(
        self,
        reference,
        *,
        expected_kid,
        expected_purpose,
    ):
        row = self.store_backend.load(reference)

        if (
            row is None
            or row.key_type != "signing"
            or row.kid != expected_kid
            or row.purpose != expected_purpose
        ):
            raise SigningKeyUnavailableError(
                "Signing key unavailable"
            )

        try:
            raw = self.store_backend.decrypt(row)
            return Ed25519PrivateKey.from_private_bytes(raw)

        except (KeyEncryptionError, ValueError):
            raise SigningKeyUnavailableError(
                "Signing key authentication failed"
            ) from None

    def delete(self, reference):
        self.store_backend.delete(reference, "signing")


class PersistentEphemeralKeyProvider:

    def __init__(self, session_factory, master_key):
        self.store_backend = EncryptedKeyStore(
            session_factory,
            master_key,
        )

    @staticmethod
    def _now_ms():
        return time.time_ns() // 1_000_000

    def store(self, private_key, expires_at_ms):

        if not isinstance(private_key, X25519PrivateKey):
            raise TypeError("Expected X25519 private key")

        if (
            type(expires_at_ms) is not int
            or expires_at_ms <= self._now_ms()
        ):
            raise ValueError("Cannot store expired key")

        if not isinstance(
            self.store_backend.session_factory,
            TransactionalKeySessionFactory,
        ):
            self.cleanup_expired()

        reference = f"ephemeral:{uuid4()}"

        self.store_backend.store(
            reference=reference,
            key_type="ephemeral",
            private_key=private_key.private_bytes_raw(),
            expires_at_ms=expires_at_ms,
        )

        return reference

    def get(self, reference):
        row = self.store_backend.load(reference)

        if (
            row is None
            or row.key_type != "ephemeral"
            or row.expires_at_ms is None
            or row.expires_at_ms <= self._now_ms()
        ):
            raise KeyNotFoundError("Ephemeral key unavailable")

        try:
            raw = self.store_backend.decrypt(row)
            private_key = X25519PrivateKey.from_private_bytes(raw)

        except (KeyEncryptionError, ValueError):
            raise KeyStorageError(
                "Stored key authentication failed"
            ) from None

        if row.expires_at_ms <= self._now_ms():
            raise KeyNotFoundError("Ephemeral key expired")

        return private_key

    def delete(self, reference):
        self.store_backend.delete(reference, "ephemeral")

    def cleanup_expired(self):
        return self.store_backend.cleanup_expired(
            self._now_ms()
        )
