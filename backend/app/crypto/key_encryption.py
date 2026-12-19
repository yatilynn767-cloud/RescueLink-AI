import json
import os

from dataclasses import dataclass, field
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.encoding import b64url_decode


MASTER_KEY_ENV = "RESCUELINK_KEY_ENCRYPTION_KEY"
ENCRYPTION_VERSION = 1


class KeyEncryptionError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class EncryptedKeyMaterial:
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)
    encryption_version: int = ENCRYPTION_VERSION


def load_master_key(
    environment: Mapping[str, str] | None = None,
) -> bytes:

    if environment is None:
        environment = os.environ

    encoded = environment.get(MASTER_KEY_ENV)

    if not encoded:
        raise KeyEncryptionError(
            "Key encryption secret is not configured"
        )

    try:
        return b64url_decode(
            encoded,
            expected_length=32,
        )
    except (ValueError, TypeError):
        raise KeyEncryptionError(
            "Invalid key encryption configuration"
        ) from None


def build_key_aad(
    *,
    reference: str,
    key_type: str,
    kid: str | None = None,
    purpose: str | None = None,
    expires_at_ms: int | None = None,
    encryption_version: int = ENCRYPTION_VERSION,
) -> bytes:

    metadata = {
        "domain": "rescuelink:private-key-storage",
        "reference": reference,
        "key_type": key_type,
        "kid": kid,
        "purpose": purpose,
        "expires_at_ms": expires_at_ms,
        "encryption_version": encryption_version,
    }

    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


class KeyEncryptionService:

    def __init__(self, master_key: bytes):

        if (
            not isinstance(master_key, bytes)
            or len(master_key) != 32
        ):
            raise KeyEncryptionError(
                "Expected a 256-bit encryption key"
            )

        self._cipher = AESGCM(master_key)

    def encrypt(
        self,
        private_key: bytes,
        *,
        aad: bytes,
    ) -> EncryptedKeyMaterial:

        if (
            not isinstance(private_key, bytes)
            or len(private_key) != 32
        ):
            raise KeyEncryptionError(
                "Invalid private key material"
            )

        if not isinstance(aad, bytes) or not aad:
            raise KeyEncryptionError(
                "Invalid key metadata"
            )

        nonce = os.urandom(12)

        ciphertext = self._cipher.encrypt(
            nonce,
            private_key,
            aad,
        )

        return EncryptedKeyMaterial(
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def decrypt(
        self,
        material: EncryptedKeyMaterial,
        *,
        aad: bytes,
    ) -> bytes:

        if material.encryption_version != ENCRYPTION_VERSION:
            raise KeyEncryptionError(
                "Unsupported encryption version"
            )

        if (
            len(material.nonce) != 12
            or len(material.ciphertext) != 48
        ):
            raise KeyEncryptionError(
                "Invalid encrypted key material"
            )

        if not isinstance(aad, bytes) or not aad:
            raise KeyEncryptionError(
                "Invalid key metadata"
            )

        try:
            plaintext = self._cipher.decrypt(
                material.nonce,
                material.ciphertext,
                aad,
            )
        except (InvalidTag, ValueError):
            raise KeyEncryptionError(
                "Private key authentication failed"
            ) from None

        if len(plaintext) != 32:
            raise KeyEncryptionError(
                "Invalid decrypted key material"
            )

        return plaintext
