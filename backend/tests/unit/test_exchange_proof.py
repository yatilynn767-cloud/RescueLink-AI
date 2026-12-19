import os

import pytest

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.enrollment_proof import (
    build_enrollment_transcript,
    generate_exchange_private_key,
    get_exchange_public_key,
    derive_shared_secret,
    derive_exchange_key,
    compute_exchange_proof,
    verify_exchange_proof,
)

from backend.app.crypto.identity import derive_device_id

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


@pytest.fixture
def enrollment_data():
    device_private = generate_exchange_private_key()
    server_private = generate_exchange_private_key()

    device_public = get_exchange_public_key(device_private)

    server_public = get_exchange_public_key(server_private)

    signing_public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    device_id = derive_device_id(
        signing_public,
        device_public,
    )

    nonce = b64url_encode(os.urandom(32))

    transcript = build_enrollment_transcript(
        challenge_id="challenge-001",
        team_id="team-001",
        device_id=device_id,
        nonce=nonce,
        server_x25519_public_key=b64url_encode(server_public),
    )

    shared_secret = derive_shared_secret(
        device_private,
        server_public,
    )

    proof = compute_exchange_proof(
        shared_secret,
        nonce,
        transcript,
    )

    return {
        "device_private": device_private,
        "server_private": server_private,
        "device_public": b64url_encode(device_public),
        "shared_secret": shared_secret,
        "nonce": nonce,
        "transcript": transcript,
        "proof": b64url_encode(proof),
    }


def test_derived_key_length(enrollment_data):
    key = derive_exchange_key(
        enrollment_data["shared_secret"],
        enrollment_data["nonce"],
    )

    assert len(key) == 32


def test_deterministic_key(enrollment_data):
    secret = enrollment_data["shared_secret"]
    nonce = enrollment_data["nonce"]

    assert derive_exchange_key(secret, nonce) == derive_exchange_key(secret, nonce)


def test_different_nonce(enrollment_data):
    secret = enrollment_data["shared_secret"]

    first_key = derive_exchange_key(
        secret,
        enrollment_data["nonce"],
    )

    second_key = derive_exchange_key(
        secret,
        b64url_encode(os.urandom(32)),
    )

    assert first_key != second_key


def test_proof_length(enrollment_data):
    proof = compute_exchange_proof(
        enrollment_data["shared_secret"],
        enrollment_data["nonce"],
        enrollment_data["transcript"],
    )

    assert len(proof) == 32


def test_valid_exchange_proof(enrollment_data):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            data["nonce"],
            data["transcript"],
            data["proof"],
        )
        is True
    )


def test_modified_transcript(enrollment_data):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            data["nonce"],
            data["transcript"] + b"modified",
            data["proof"],
        )
        is False
    )


def test_wrong_nonce(enrollment_data):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            b64url_encode(os.urandom(32)),
            data["transcript"],
            data["proof"],
        )
        is False
    )


def test_wrong_private_key(enrollment_data):
    data = enrollment_data

    wrong_private = generate_exchange_private_key()

    assert (
        verify_exchange_proof(
            wrong_private,
            data["device_public"],
            data["nonce"],
            data["transcript"],
            data["proof"],
        )
        is False
    )


def test_wrong_device_public_key(enrollment_data):
    data = enrollment_data

    wrong_public = get_exchange_public_key(generate_exchange_private_key())

    assert (
        verify_exchange_proof(
            data["server_private"],
            b64url_encode(wrong_public),
            data["nonce"],
            data["transcript"],
            data["proof"],
        )
        is False
    )


def test_modified_proof(enrollment_data):
    data = enrollment_data

    from backend.app.crypto.encoding import b64url_decode

    raw_proof = b64url_decode(data["proof"])

    modified = bytes([raw_proof[0] ^ 1]) + raw_proof[1:]

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            data["nonce"],
            data["transcript"],
            b64url_encode(modified),
        )
        is False
    )


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_invalid_proof_length(enrollment_data, length):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            data["nonce"],
            data["transcript"],
            b64url_encode(bytes(length)),
        )
        is False
    )


def test_invalid_proof_encoding(enrollment_data):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            data["device_public"],
            data["nonce"],
            data["transcript"],
            "invalid=",
        )
        is False
    )


def test_zero_shared_secret(enrollment_data):
    with pytest.raises(ValueError):
        derive_exchange_key(
            bytes(32),
            enrollment_data["nonce"],
        )


def test_invalid_secret_length(enrollment_data):
    with pytest.raises(ValueError):
        derive_exchange_key(
            bytes(31),
            enrollment_data["nonce"],
        )


def test_invalid_nonce_length(enrollment_data):
    with pytest.raises(ValueError):
        derive_exchange_key(
            enrollment_data["shared_secret"],
            b64url_encode(bytes(31)),
        )


def test_empty_transcript(enrollment_data):
    with pytest.raises(ValueError):
        compute_exchange_proof(
            enrollment_data["shared_secret"],
            enrollment_data["nonce"],
            b"",
        )


def test_invalid_transcript_type(enrollment_data):
    with pytest.raises(TypeError):
        compute_exchange_proof(
            enrollment_data["shared_secret"],
            enrollment_data["nonce"],
            "invalid",
        )


def test_zero_peer_public_key(enrollment_data):
    data = enrollment_data

    assert (
        verify_exchange_proof(
            data["server_private"],
            b64url_encode(bytes(32)),
            data["nonce"],
            data["transcript"],
            data["proof"],
        )
        is False
    )
