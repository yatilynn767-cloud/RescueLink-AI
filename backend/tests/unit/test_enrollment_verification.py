"""Tests for dual-key enrollment verification."""

from dataclasses import replace
from uuid import uuid4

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

from backend.app.crypto.identity import (
    derive_device_id,
)

from backend.app.crypto.enrollment_proof import (
    derive_shared_secret,
    compute_exchange_proof,
)

from backend.app.services.enrollment_challenge import (
    create_enrollment_challenge,
    current_time_ms,
)

from backend.app.services.enrollment_verification import (
    verify_enrollment_proofs,
    validate_proof_payload,
    EnrollmentProof,
    InvalidProofError,
    ChallengeBindingError,
    ChallengeExpiredError,
)


@pytest.fixture
def enrollment():

    signing_private = Ed25519PrivateKey.generate()

    exchange_private = X25519PrivateKey.generate()

    signing_public = signing_private.public_key().public_bytes_raw()

    exchange_public = exchange_private.public_key().public_bytes_raw()

    member_id = str(uuid4())
    team_id = str(uuid4())

    challenge = create_enrollment_challenge(
        member_id=member_id,
        team_id=team_id,
        device_id=derive_device_id(
            signing_public,
            exchange_public,
        ),
        signing_public_key=b64url_encode(signing_public),
        exchange_public_key=b64url_encode(exchange_public),
        purpose="enroll",
    )

    transcript = challenge.transcript()

    signing_proof = signing_private.sign(transcript)

    shared_secret = derive_shared_secret(
        exchange_private,
        b64url_decode(challenge.server_x25519_public_key),
    )

    exchange_proof = compute_exchange_proof(
        shared_secret,
        challenge.nonce,
        transcript,
    )

    return {
        "challenge": challenge,
        "authenticated_member_id": member_id,
        "authorized_team_id": team_id,
        "payload": {
            "signing_proof": b64url_encode(signing_proof),
            "exchange_proof": b64url_encode(exchange_proof),
        },
    }


def tamper_proof(value):

    raw = bytearray(b64url_decode(value))

    raw[0] ^= 1

    return b64url_encode(bytes(raw))


def test_valid_dual_proofs(enrollment):

    assert verify_enrollment_proofs(**enrollment) is True


def test_valid_proof_payload(enrollment):

    result = validate_proof_payload(enrollment["payload"])

    assert isinstance(result, EnrollmentProof)


@pytest.mark.parametrize(
    "field",
    ["signing_proof", "exchange_proof"],
)
def test_modified_proof(enrollment, field):

    enrollment["payload"][field] = tamper_proof(enrollment["payload"][field])

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_both_proofs_modified(enrollment):

    for field in enrollment["payload"]:
        enrollment["payload"][field] = tamper_proof(enrollment["payload"][field])

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_wrong_member(enrollment):

    enrollment["authenticated_member_id"] = str(uuid4())

    with pytest.raises(ChallengeBindingError):
        verify_enrollment_proofs(**enrollment)


def test_wrong_team(enrollment):

    enrollment["authorized_team_id"] = str(uuid4())

    with pytest.raises(ChallengeBindingError):
        verify_enrollment_proofs(**enrollment)


def test_expired_challenge(enrollment):

    enrollment["challenge"] = replace(
        enrollment["challenge"],
        expires_at_ms=current_time_ms() - 1,
    )

    with pytest.raises(ChallengeExpiredError):
        verify_enrollment_proofs(**enrollment)


def test_modified_device_id(enrollment):

    enrollment["challenge"] = replace(
        enrollment["challenge"],
        device_id="0" * 64,
    )

    with pytest.raises(ChallengeBindingError):
        verify_enrollment_proofs(**enrollment)


def test_modified_challenge_id(enrollment):

    enrollment["challenge"] = replace(
        enrollment["challenge"],
        challenge_id=str(uuid4()),
    )

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_modified_nonce(enrollment):

    challenge = enrollment["challenge"]

    enrollment["challenge"] = replace(
        challenge,
        nonce=tamper_proof(challenge.nonce),
    )

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_invalid_purpose(enrollment):

    enrollment["challenge"] = replace(
        enrollment["challenge"],
        purpose="admin",
    )

    with pytest.raises(ChallengeBindingError):
        verify_enrollment_proofs(**enrollment)


def test_modified_server_public_key(enrollment):

    other_key = X25519PrivateKey.generate().public_key().public_bytes_raw()

    enrollment["challenge"] = replace(
        enrollment["challenge"],
        server_x25519_public_key=b64url_encode(other_key),
    )

    with pytest.raises(ChallengeBindingError):
        verify_enrollment_proofs(**enrollment)


@pytest.mark.parametrize(
    "field",
    ["signing_proof", "exchange_proof"],
)
def test_missing_proof(enrollment, field):

    del enrollment["payload"][field]

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_unexpected_proof_field(enrollment):

    enrollment["payload"]["status"] = "approved"

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


@pytest.mark.parametrize(
    "value",
    [None, [], 123, "invalid"],
)
def test_invalid_payload_type(value):

    with pytest.raises(InvalidProofError):
        validate_proof_payload(value)


@pytest.mark.parametrize(
    "field",
    ["signing_proof", "exchange_proof"],
)
def test_invalid_proof_encoding(enrollment, field):

    enrollment["payload"][field] = "invalid="

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


@pytest.mark.parametrize(
    "field,length",
    [
        ("signing_proof", 63),
        ("signing_proof", 65),
        ("exchange_proof", 31),
        ("exchange_proof", 33),
    ],
)
def test_invalid_proof_length(
    enrollment,
    field,
    length,
):

    enrollment["payload"][field] = b64url_encode(bytes(length))

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_wrong_signing_private_key(enrollment):

    wrong_key = Ed25519PrivateKey.generate()

    signature = wrong_key.sign(enrollment["challenge"].transcript())

    enrollment["payload"]["signing_proof"] = b64url_encode(signature)

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)


def test_wrong_exchange_private_key(enrollment):

    wrong_key = X25519PrivateKey.generate()

    challenge = enrollment["challenge"]

    shared_secret = derive_shared_secret(
        wrong_key,
        b64url_decode(challenge.server_x25519_public_key),
    )

    proof = compute_exchange_proof(
        shared_secret,
        challenge.nonce,
        challenge.transcript(),
    )

    enrollment["payload"]["exchange_proof"] = b64url_encode(proof)

    with pytest.raises(InvalidProofError):
        verify_enrollment_proofs(**enrollment)
