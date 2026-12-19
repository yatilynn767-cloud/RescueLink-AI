"""Enrollment retry identity and replay protection."""

import hashlib
import hmac

from backend.app.crypto.encoding import b64url_decode
from backend.app.services.enrollment_verification import (
    validate_proof_payload,
    EnrollmentVerificationError,
    ChallengeBindingError,
)


class ChallengeConsumedError(EnrollmentVerificationError):
    """A consumed challenge cannot authorize another request."""


def calculate_proof_hash(payload: object) -> str:
    """Calculate a stable digest of both validated proofs."""

    proof = validate_proof_payload(payload)

    signing_proof = b64url_decode(
        proof.signing_proof,
        expected_length=64,
    )

    exchange_proof = b64url_decode(
        proof.exchange_proof,
        expected_length=32,
    )

    return hashlib.sha256(signing_proof + exchange_proof).hexdigest()


def validate_consumed_retry(
    *,
    original_member_id: str,
    original_team_id: str,
    authenticated_member_id: str,
    authorized_team_id: str,
    stored_proof_hash: str,
    payload: object,
) -> bool:
    """Accept only an identical retry by the original requester."""

    if authenticated_member_id != original_member_id:
        raise ChallengeBindingError("Challenge requester mismatch")

    if authorized_team_id != original_team_id:
        raise ChallengeBindingError("Challenge team mismatch")

    if (
        not isinstance(stored_proof_hash, str)
        or len(stored_proof_hash) != 64
        or any(char not in "0123456789abcdef" for char in stored_proof_hash)
    ):
        raise ChallengeConsumedError("Invalid stored proof hash")

    received_proof_hash = calculate_proof_hash(payload)

    if not hmac.compare_digest(
        stored_proof_hash,
        received_proof_hash,
    ):
        raise ChallengeConsumedError("Challenge already consumed")

    return True
