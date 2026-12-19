import pytest

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.enrollment_proof import (
    generate_exchange_private_key,
    get_exchange_public_key,
    derive_shared_secret,
    derive_shared_secret_from_encoded_key,
)


@pytest.fixture
def exchange_keys():
    device_private = generate_exchange_private_key()
    server_private = generate_exchange_private_key()

    return device_private, server_private


def test_generate_private_key():
    private_key = generate_exchange_private_key()

    assert isinstance(private_key, X25519PrivateKey)


def test_public_key_length(exchange_keys):
    device_private, _ = exchange_keys

    public_key = get_exchange_public_key(device_private)

    assert isinstance(public_key, bytes)
    assert len(public_key) == 32


def test_matching_shared_secrets(exchange_keys):
    device_private, server_private = exchange_keys

    device_public = get_exchange_public_key(device_private)

    server_public = get_exchange_public_key(server_private)

    device_secret = derive_shared_secret(
        device_private,
        server_public,
    )

    server_secret = derive_shared_secret(
        server_private,
        device_public,
    )

    assert device_secret == server_secret


def test_shared_secret_length(exchange_keys):
    device_private, server_private = exchange_keys

    secret = derive_shared_secret(
        device_private,
        get_exchange_public_key(server_private),
    )

    assert len(secret) == 32


def test_different_peer_key(exchange_keys):
    device_private, server_private = exchange_keys

    another_private = generate_exchange_private_key()

    first_secret = derive_shared_secret(
        device_private,
        get_exchange_public_key(server_private),
    )

    second_secret = derive_shared_secret(
        device_private,
        get_exchange_public_key(another_private),
    )

    assert first_secret != second_secret


def test_encoded_public_key(exchange_keys):
    device_private, server_private = exchange_keys

    server_public = get_exchange_public_key(server_private)

    assert derive_shared_secret_from_encoded_key(
        device_private,
        b64url_encode(server_public),
    ) == derive_shared_secret(
        device_private,
        server_public,
    )


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_invalid_public_key_length(exchange_keys, length):
    device_private, _ = exchange_keys

    with pytest.raises(ValueError):
        derive_shared_secret(
            device_private,
            bytes(length),
        )


def test_all_zero_public_key(exchange_keys):
    device_private, _ = exchange_keys

    with pytest.raises(ValueError):
        derive_shared_secret(
            device_private,
            bytes(32),
        )


def test_low_order_public_key(exchange_keys):
    device_private, _ = exchange_keys

    low_order_key = b"\x01" + bytes(31)

    with pytest.raises(ValueError):
        derive_shared_secret(
            device_private,
            low_order_key,
        )


def test_invalid_encoded_public_key(exchange_keys):
    device_private, _ = exchange_keys

    with pytest.raises(ValueError):
        derive_shared_secret_from_encoded_key(
            device_private,
            "invalid=",
        )


def test_invalid_private_key_type():
    with pytest.raises(TypeError):
        derive_shared_secret(
            bytes(32),
            bytes(32),
        )


def test_invalid_public_key_type(exchange_keys):
    device_private, _ = exchange_keys

    with pytest.raises(TypeError):
        derive_shared_secret(
            device_private,
            "invalid",
        )
