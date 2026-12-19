"""Tests for enrollment request validation."""

from uuid import uuid4

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.identity import derive_device_id

from backend.app.schemas.enrollment_request import (
    EnrollmentRequest,
    EnrollmentValidationError,
    validate_enrollment_request,
)

from backend.app.services.enrollment_challenge import (
    create_enrollment_challenge,
)


@pytest.fixture
def payload():

    signing_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    exchange_key = X25519PrivateKey.generate().public_key().public_bytes_raw()

    return {
        "team_id": str(uuid4()),
        "device_id": derive_device_id(
            signing_key,
            exchange_key,
        ),
        "device_public_keys": {
            "s": b64url_encode(signing_key),
            "x": b64url_encode(exchange_key),
        },
        "purpose": "enroll",
    }


def test_valid_request(payload):

    result = validate_enrollment_request(payload)

    assert isinstance(result, EnrollmentRequest)
    assert result.team_id == payload["team_id"]
    assert result.device_id == payload["device_id"]


def test_valid_renewal(payload):

    payload["purpose"] = "renew"

    result = validate_enrollment_request(payload)

    assert result.purpose == "renew"


@pytest.mark.parametrize(
    "value",
    [None, [], "invalid", 123, True],
)
def test_invalid_request_type(value):

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(value)


@pytest.mark.parametrize(
    "field",
    [
        "team_id",
        "device_id",
        "device_public_keys",
        "purpose",
    ],
)
def test_missing_fields(payload, field):

    del payload[field]

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize(
    "field",
    [
        "member_id",
        "role",
        "permissions",
        "status",
    ],
)
def test_unexpected_fields(payload, field):

    payload[field] = "unauthorized"

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize(
    "value",
    ["invalid", "", None, 123],
)
def test_invalid_team_id(payload, value):

    payload["team_id"] = value

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * 63,
        "a" * 65,
        "G" * 64,
        "A" * 64,
        None,
    ],
)
def test_invalid_device_id(payload, value):

    payload["device_id"] = value

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


def test_device_fingerprint_mismatch(payload):

    payload["device_id"] = "0" * 64

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize(
    "value",
    ["delete", "admin", "", None],
)
def test_invalid_purpose(payload, value):

    payload["purpose"] = value

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize(
    "value",
    [None, [], "invalid", 123],
)
def test_invalid_public_keys_object(payload, value):

    payload["device_public_keys"] = value

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize("key", ["s", "x"])
def test_missing_public_key(payload, key):

    del payload["device_public_keys"][key]

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


def test_unexpected_public_key_field(payload):

    payload["device_public_keys"]["private"] = "secret"

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize("key", ["s", "x"])
def test_invalid_public_key_encoding(payload, key):

    payload["device_public_keys"][key] = "invalid="

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


@pytest.mark.parametrize("key", ["s", "x"])
def test_invalid_public_key_length(payload, key):

    payload["device_public_keys"][key] = b64url_encode(bytes(31))

    with pytest.raises(EnrollmentValidationError):
        validate_enrollment_request(payload)


def test_authenticated_member_binding(payload):

    request = validate_enrollment_request(payload)

    member_id = str(uuid4())

    arguments = request.to_challenge_arguments(authenticated_member_id=member_id)

    assert arguments["member_id"] == member_id
    assert arguments["team_id"] == payload["team_id"]


def test_request_to_challenge_integration(payload):

    request = validate_enrollment_request(payload)

    member_id = str(uuid4())

    challenge = create_enrollment_challenge(
        **request.to_challenge_arguments(authenticated_member_id=member_id)
    )

    assert challenge.member_id == member_id
    assert challenge.team_id == request.team_id
    assert challenge.device_id == request.device_id
    assert challenge.purpose == request.purpose
