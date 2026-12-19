import hashlib
import re

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.identity import (
    decode_signing_public_key,
    decode_exchange_public_key,
    derive_device_id,
    derive_device_id_from_encoded_keys,
)


@pytest.fixture
def public_keys():
    signing_key = Ed25519PrivateKey.generate()
    exchange_key = X25519PrivateKey.generate()

    return (
        signing_key.public_key().public_bytes_raw(),
        exchange_key.public_key().public_bytes_raw(),
    )


def test_decode_signing_key(public_keys):
    signing_key, _ = public_keys

    assert decode_signing_public_key(b64url_encode(signing_key)) == signing_key


def test_decode_exchange_key(public_keys):
    _, exchange_key = public_keys

    assert decode_exchange_public_key(b64url_encode(exchange_key)) == exchange_key


def test_device_id_format(public_keys):
    device_id = derive_device_id(*public_keys)

    assert len(device_id) == 64
    assert re.fullmatch(r"[0-9a-f]{64}", device_id)


def test_device_id_matches_sha256(public_keys):
    signing_key, exchange_key = public_keys

    expected = hashlib.sha256(signing_key + exchange_key).hexdigest()

    assert (
        derive_device_id(
            signing_key,
            exchange_key,
        )
        == expected
    )


def test_device_id_is_deterministic(public_keys):
    assert derive_device_id(*public_keys) == derive_device_id(*public_keys)


def test_different_signing_key(public_keys):
    signing_key, exchange_key = public_keys

    new_signing_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    assert derive_device_id(
        signing_key,
        exchange_key,
    ) != derive_device_id(
        new_signing_key,
        exchange_key,
    )


def test_different_exchange_key(public_keys):
    signing_key, exchange_key = public_keys

    new_exchange_key = X25519PrivateKey.generate().public_key().public_bytes_raw()

    assert derive_device_id(
        signing_key,
        exchange_key,
    ) != derive_device_id(
        signing_key,
        new_exchange_key,
    )


def test_encoded_keys(public_keys):
    signing_key, exchange_key = public_keys

    assert derive_device_id_from_encoded_keys(
        b64url_encode(signing_key),
        b64url_encode(exchange_key),
    ) == derive_device_id(
        signing_key,
        exchange_key,
    )


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_invalid_signing_key_length(length):
    with pytest.raises(ValueError):
        derive_device_id(
            bytes(length),
            bytes(32),
        )


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_invalid_exchange_key_length(length):
    with pytest.raises(ValueError):
        derive_device_id(
            bytes(32),
            bytes(length),
        )


def test_invalid_encoded_signing_key():
    with pytest.raises(ValueError):
        decode_signing_public_key("invalid=")


def test_invalid_encoded_exchange_key():
    with pytest.raises(ValueError):
        decode_exchange_public_key("invalid=")


def test_key_order_matters(public_keys):
    signing_key, exchange_key = public_keys

    assert derive_device_id(
        signing_key,
        exchange_key,
    ) != derive_device_id(
        exchange_key,
        signing_key,
    )


def test_invalid_key_type():
    with pytest.raises(TypeError):
        derive_device_id("invalid", bytes(32))
