import pytest

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.enrollment_proof import (
    build_enrollment_transcript,
)


@pytest.fixture
def transcript_fields():
    return {
        "challenge_id": "challenge-001",
        "team_id": "team-001",
        "device_id": "a" * 64,
        "nonce": b64url_encode(bytes(range(32))),
        "server_x25519_public_key": b64url_encode(bytes(range(32, 64))),
    }


def test_exact_transcript(transcript_fields):
    fields = transcript_fields

    expected = (
        "rescuelink:device-enrollment:v1\n"
        "challenge-001\n"
        "team-001\n"
        + "a" * 64
        + "\n"
        + fields["nonce"]
        + "\n"
        + fields["server_x25519_public_key"]
    ).encode("ascii")

    assert build_enrollment_transcript(**fields) == expected


def test_transcript_returns_bytes(transcript_fields):
    result = build_enrollment_transcript(**transcript_fields)

    assert isinstance(result, bytes)


def test_no_trailing_newline(transcript_fields):
    result = build_enrollment_transcript(**transcript_fields)

    assert not result.endswith(b"\n")


def test_lf_only(transcript_fields):
    result = build_enrollment_transcript(**transcript_fields)

    assert b"\r" not in result
    assert result.count(b"\n") == 5


def test_deterministic_transcript(transcript_fields):
    first = build_enrollment_transcript(**transcript_fields)

    second = build_enrollment_transcript(**transcript_fields)

    assert first == second


@pytest.mark.parametrize(
    "field",
    [
        "challenge_id",
        "team_id",
        "device_id",
        "nonce",
        "server_x25519_public_key",
    ],
)
def test_empty_field(transcript_fields, field):
    transcript_fields[field] = ""

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


@pytest.mark.parametrize(
    "value",
    [
        "challenge\ninjected",
        "challenge\rinjected",
        "challenge\tinjected",
        "challenge injected",
        "မြန်မာ",
    ],
)
def test_invalid_characters(transcript_fields, value):
    transcript_fields["challenge_id"] = value

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


@pytest.mark.parametrize(
    "device_id",
    [
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "z" * 64,
    ],
)
def test_invalid_device_id(transcript_fields, device_id):
    transcript_fields["device_id"] = device_id

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


def test_invalid_nonce(transcript_fields):
    transcript_fields["nonce"] = b64url_encode(bytes(31))

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


def test_invalid_server_key(transcript_fields):
    transcript_fields["server_x25519_public_key"] = b64url_encode(bytes(31))

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


def test_padded_nonce(transcript_fields):
    transcript_fields["nonce"] += "="

    with pytest.raises(ValueError):
        build_enrollment_transcript(**transcript_fields)


def test_invalid_field_type(transcript_fields):
    transcript_fields["team_id"] = 123

    with pytest.raises(TypeError):
        build_enrollment_transcript(**transcript_fields)
