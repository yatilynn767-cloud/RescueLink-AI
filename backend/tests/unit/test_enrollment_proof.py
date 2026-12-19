import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.enrollment_proof import (
    verify_ed25519_signature,
    verify_encoded_signature,
)


@pytest.fixture
def signed_message():
    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes_raw()

    message = b"RescueLink enrollment test"

    signature = private_key.sign(message)

    return public_key, message, signature


def test_valid_signature(signed_message):
    public_key, message, signature = signed_message

    assert (
        verify_ed25519_signature(
            public_key,
            message,
            signature,
        )
        is True
    )


def test_modified_message(signed_message):
    public_key, message, signature = signed_message

    assert (
        verify_ed25519_signature(
            public_key,
            message + b"modified",
            signature,
        )
        is False
    )


def test_wrong_public_key(signed_message):
    _, message, signature = signed_message

    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    assert (
        verify_ed25519_signature(
            wrong_key,
            message,
            signature,
        )
        is False
    )


def test_modified_signature(signed_message):
    public_key, message, signature = signed_message

    modified_signature = bytes([signature[0] ^ 1]) + signature[1:]

    assert (
        verify_ed25519_signature(
            public_key,
            message,
            modified_signature,
        )
        is False
    )


@pytest.mark.parametrize("length", [0, 31, 33, 64])
def test_invalid_public_key_length(signed_message, length):
    _, message, signature = signed_message

    assert (
        verify_ed25519_signature(
            bytes(length),
            message,
            signature,
        )
        is False
    )


@pytest.mark.parametrize("length", [0, 32, 63, 65])
def test_invalid_signature_length(signed_message, length):
    public_key, message, _ = signed_message

    assert (
        verify_ed25519_signature(
            public_key,
            message,
            bytes(length),
        )
        is False
    )


def test_encoded_signature(signed_message):
    public_key, message, signature = signed_message

    assert (
        verify_encoded_signature(
            b64url_encode(public_key),
            message,
            b64url_encode(signature),
        )
        is True
    )


def test_invalid_encoded_public_key(signed_message):
    _, message, signature = signed_message

    assert (
        verify_encoded_signature(
            "invalid=",
            message,
            b64url_encode(signature),
        )
        is False
    )


def test_invalid_encoded_signature(signed_message):
    public_key, message, _ = signed_message

    assert (
        verify_encoded_signature(
            b64url_encode(public_key),
            message,
            "invalid=",
        )
        is False
    )


def test_invalid_input_type(signed_message):
    public_key, message, signature = signed_message

    with pytest.raises(TypeError):
        verify_ed25519_signature(
            public_key,
            "invalid message",
            signature,
        )
