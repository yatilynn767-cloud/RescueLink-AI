"""Device identity and public key fingerprinting."""

import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PublicKey,
)

from .encoding import b64url_decode

PUBLIC_KEY_LENGTH = 32


def decode_signing_public_key(value: str) -> bytes:
    """Decode an Ed25519 public key."""
    raw_key = b64url_decode(
        value,
        expected_length=PUBLIC_KEY_LENGTH,
    )

    Ed25519PublicKey.from_public_bytes(raw_key)

    return raw_key


def decode_exchange_public_key(value: str) -> bytes:
    """Decode an X25519 public key."""
    raw_key = b64url_decode(
        value,
        expected_length=PUBLIC_KEY_LENGTH,
    )

    X25519PublicKey.from_public_bytes(raw_key)

    return raw_key


def derive_device_id(
    signing_public_key: bytes,
    exchange_public_key: bytes,
) -> str:
    """Derive the device ID from both raw public keys."""

    if not isinstance(signing_public_key, bytes):
        raise TypeError("Signing public key must be bytes")

    if not isinstance(exchange_public_key, bytes):
        raise TypeError("Exchange public key must be bytes")

    if len(signing_public_key) != PUBLIC_KEY_LENGTH:
        raise ValueError("Invalid Ed25519 public key length")

    if len(exchange_public_key) != PUBLIC_KEY_LENGTH:
        raise ValueError("Invalid X25519 public key length")

    combined_keys = signing_public_key + exchange_public_key

    return hashlib.sha256(combined_keys).hexdigest()


def derive_device_id_from_encoded_keys(
    signing_public_key: str,
    exchange_public_key: str,
) -> str:
    """Derive a device ID from Base64URL public keys."""

    signing_key = decode_signing_public_key(signing_public_key)

    exchange_key = decode_exchange_public_key(exchange_public_key)

    return derive_device_id(signing_key, exchange_key)
