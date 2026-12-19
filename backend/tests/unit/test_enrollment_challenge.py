"""Tests for device enrollment challenge generation."""

from uuid import uuid4, UUID

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)

from backend.app.crypto.identity import derive_device_id

from backend.app.services.enrollment_challenge import (
    create_enrollment_challenge,
    CHALLENGE_TTL_MS,
)


@pytest.fixture
def request_data():

    signing_key = Ed25519PrivateKey.generate()

    exchange_key = X25519PrivateKey.generate()

    raw_signing_key = signing_key.public_key().public_bytes_raw()

    raw_exchange_key = exchange_key.public_key().public_bytes_raw()

    return {
        "member_id": str(uuid4()),
        "team_id": str(uuid4()),
        "device_id": derive_device_id(
            raw_signing_key,
            raw_exchange_key,
        ),
        "signing_public_key": b64url_encode(raw_signing_key),
        "exchange_public_key": b64url_encode(raw_exchange_key),
        "purpose": "enroll",
    }


def test_create_challenge(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.device_id == request_data["device_id"]


def test_challenge_uuid(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert UUID(challenge.challenge_id).version == 4


def test_unique_challenge_ids(request_data):

    first = create_enrollment_challenge(**request_data)
    second = create_enrollment_challenge(**request_data)

    assert first.challenge_id != second.challenge_id


def test_nonce_length(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert len(b64url_decode(challenge.nonce)) == 32


def test_unique_nonces(request_data):

    first = create_enrollment_challenge(**request_data)
    second = create_enrollment_challenge(**request_data)

    assert first.nonce != second.nonce


def test_server_public_key_length(request_data):

    challenge = create_enrollment_challenge(**request_data)

    raw_key = b64url_decode(challenge.server_x25519_public_key)

    assert len(raw_key) == 32


def test_unique_server_keys(request_data):

    first = create_enrollment_challenge(**request_data)
    second = create_enrollment_challenge(**request_data)

    assert first.server_x25519_public_key != second.server_x25519_public_key


def test_private_key_matches_public_key(request_data):

    challenge = create_enrollment_challenge(**request_data)

    actual = challenge.server_private_key.public_key().public_bytes_raw()

    assert b64url_encode(actual) == (challenge.server_x25519_public_key)


def test_challenge_lifetime(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert (challenge.expires_at_ms - challenge.created_at_ms) == CHALLENGE_TTL_MS


def test_not_expired(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert not challenge.is_expired(challenge.expires_at_ms - 1)


def test_expired_at_boundary(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.is_expired(challenge.expires_at_ms)


def test_expired_challenge(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.is_expired(challenge.expires_at_ms + 1000)


def test_member_binding(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.member_id == request_data["member_id"]


def test_team_binding(request_data):

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.team_id == request_data["team_id"]


@pytest.mark.parametrize(
    "purpose",
    ["enroll", "renew"],
)
def test_valid_purpose(request_data, purpose):

    request_data["purpose"] = purpose

    challenge = create_enrollment_challenge(**request_data)

    assert challenge.purpose == purpose


@pytest.mark.parametrize(
    "purpose",
    ["delete", "admin", "", None],
)
def test_invalid_purpose(request_data, purpose):

    request_data["purpose"] = purpose

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_invalid_device_id(request_data):

    request_data["device_id"] = "0" * 64

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_invalid_member_id(request_data):

    request_data["member_id"] = "invalid-member"

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_invalid_team_id(request_data):

    request_data["team_id"] = "invalid-team"

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_invalid_signing_key(request_data):

    request_data["signing_public_key"] = "invalid="

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_invalid_exchange_key(request_data):

    request_data["exchange_public_key"] = "invalid="

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_zero_exchange_key(request_data):

    zero_key = bytes(32)

    request_data["exchange_public_key"] = b64url_encode(zero_key)

    request_data["device_id"] = derive_device_id(
        b64url_decode(request_data["signing_public_key"]),
        zero_key,
    )

    with pytest.raises(ValueError):
        create_enrollment_challenge(**request_data)


def test_public_response_fields(request_data):

    challenge = create_enrollment_challenge(**request_data)

    response = challenge.to_public_response()

    assert set(response) == {
        "challenge_id",
        "team_id",
        "device_id",
        "nonce",
        "server_x25519_public_key",
        "expires_at_ms",
    }


def test_private_key_not_exposed(request_data):

    challenge = create_enrollment_challenge(**request_data)

    response = challenge.to_public_response()

    assert "server_private_key" not in response

    assert "server_private_key" not in repr(challenge)


def test_transcript(request_data):

    challenge = create_enrollment_challenge(**request_data)

    expected = "\n".join(
        [
            "rescuelink:device-enrollment:v1",
            challenge.challenge_id,
            challenge.team_id,
            challenge.device_id,
            challenge.nonce,
            challenge.server_x25519_public_key,
        ]
    ).encode("ascii")

    assert challenge.transcript() == expected
