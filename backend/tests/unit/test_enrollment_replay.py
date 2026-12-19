import hashlib
from uuid import uuid4

import pytest

from backend.app.crypto.encoding import b64url_encode
from backend.app.services.enrollment_replay import (
    calculate_proof_hash,
    validate_consumed_retry,
    ChallengeConsumedError,
)
from backend.app.services.enrollment_verification import (
    ChallengeBindingError,
    InvalidProofError,
)


@pytest.fixture
def retry_data():
    member_id = str(uuid4())
    team_id = str(uuid4())

    payload = {
        "signing_proof": b64url_encode(bytes(range(64))),
        "exchange_proof": b64url_encode(bytes(range(32))),
    }

    return {
        "original_member_id": member_id,
        "original_team_id": team_id,
        "authenticated_member_id": member_id,
        "authorized_team_id": team_id,
        "stored_proof_hash": calculate_proof_hash(payload),
        "payload": payload,
    }


def test_proof_hash_length(retry_data):
    assert len(retry_data["stored_proof_hash"]) == 64


def test_exact_proof_hash(retry_data):
    expected = hashlib.sha256(bytes(range(64)) + bytes(range(32))).hexdigest()

    assert retry_data["stored_proof_hash"] == expected


def test_identical_retry(retry_data):
    assert validate_consumed_retry(**retry_data) is True


def test_wrong_member(retry_data):
    retry_data["authenticated_member_id"] = str(uuid4())

    with pytest.raises(ChallengeBindingError):
        validate_consumed_retry(**retry_data)


def test_wrong_team(retry_data):
    retry_data["authorized_team_id"] = str(uuid4())

    with pytest.raises(ChallengeBindingError):
        validate_consumed_retry(**retry_data)


def test_modified_signing_proof(retry_data):
    retry_data["payload"]["signing_proof"] = b64url_encode(b"x" * 64)

    with pytest.raises(ChallengeConsumedError):
        validate_consumed_retry(**retry_data)


def test_modified_exchange_proof(retry_data):
    retry_data["payload"]["exchange_proof"] = b64url_encode(b"x" * 32)

    with pytest.raises(ChallengeConsumedError):
        validate_consumed_retry(**retry_data)


def test_missing_proof(retry_data):
    del retry_data["payload"]["exchange_proof"]

    with pytest.raises(InvalidProofError):
        validate_consumed_retry(**retry_data)


def test_invalid_proof_encoding(retry_data):
    retry_data["payload"]["signing_proof"] = "invalid="

    with pytest.raises(InvalidProofError):
        validate_consumed_retry(**retry_data)


@pytest.mark.parametrize(
    "invalid_hash",
    ["", "a" * 63, "a" * 65, "z" * 64, None],
)
def test_invalid_stored_hash(retry_data, invalid_hash):
    retry_data["stored_proof_hash"] = invalid_hash

    with pytest.raises(ChallengeConsumedError):
        validate_consumed_retry(**retry_data)


def test_payload_order_does_not_change_hash(retry_data):
    payload = retry_data["payload"]

    reordered = {
        "exchange_proof": payload["exchange_proof"],
        "signing_proof": payload["signing_proof"],
    }

    assert calculate_proof_hash(payload) == (calculate_proof_hash(reordered))
