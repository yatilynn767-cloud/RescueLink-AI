"""Independent verification of device enrollment proofs."""

import hmac

from dataclasses import dataclass

from backend.app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)

from backend.app.crypto.identity import (
    derive_device_id_from_encoded_keys,
)

from backend.app.crypto.enrollment_proof import (
    verify_encoded_signature,
    verify_exchange_proof,
    get_exchange_public_key,
)

from backend.app.services.enrollment_challenge import (
    EnrollmentChallenge,
    current_time_ms,
    VALID_PURPOSES,
)


class EnrollmentVerificationError(ValueError):
    """Raised when enrollment verification fails."""


class ChallengeExpiredError(EnrollmentVerificationError):
    """Raised when a challenge has expired."""


class ChallengeBindingError(EnrollmentVerificationError):
    """Raised when challenge identity does not match."""


class InvalidProofError(EnrollmentVerificationError):
    """Raised when enrollment proofs are invalid."""


@dataclass(frozen=True, slots=True)
class EnrollmentProof:

    signing_proof: str
    exchange_proof: str


def validate_proof_payload(
    payload: object,
) -> EnrollmentProof:

    if not isinstance(payload, dict):
        raise InvalidProofError("Proof payload must be an object")

    if set(payload) != {
        "signing_proof",
        "exchange_proof",
    }:
        raise InvalidProofError("Invalid proof fields")

    signing_proof = payload["signing_proof"]
    exchange_proof = payload["exchange_proof"]

    try:
        b64url_decode(
            signing_proof,
            expected_length=64,
        )

        b64url_decode(
            exchange_proof,
            expected_length=32,
        )

    except (ValueError, TypeError) as exc:
        raise InvalidProofError("Invalid proof encoding") from exc

    return EnrollmentProof(
        signing_proof=signing_proof,
        exchange_proof=exchange_proof,
    )


def verify_enrollment_proofs(
    *,
    challenge: EnrollmentChallenge,
    authenticated_member_id: str,
    authorized_team_id: str,
    payload: object,
) -> bool:
    """
    Verify both enrollment proofs.

    The caller must authenticate the member, check
    current team authorization, load the challenge
    from trusted storage and enforce single-use
    consumption in a database transaction.
    """

    if authenticated_member_id != challenge.member_id:
        raise ChallengeBindingError("Challenge requester mismatch")

    if authorized_team_id != challenge.team_id:
        raise ChallengeBindingError("Challenge team mismatch")

    if challenge.purpose not in VALID_PURPOSES:
        raise ChallengeBindingError("Invalid challenge purpose")

    if challenge.is_expired():
        raise ChallengeExpiredError("Challenge has expired")

    expected_device_id = derive_device_id_from_encoded_keys(
        challenge.signing_public_key,
        challenge.exchange_public_key,
    )

    if not hmac.compare_digest(
        expected_device_id,
        challenge.device_id,
    ):
        raise ChallengeBindingError("Challenge device fingerprint mismatch")

    expected_server_public_key = b64url_encode(
        get_exchange_public_key(challenge.server_private_key)
    )

    if not hmac.compare_digest(
        expected_server_public_key,
        challenge.server_x25519_public_key,
    ):
        raise ChallengeBindingError("Server key mismatch")

    proof = validate_proof_payload(payload)

    transcript = challenge.transcript()

    signing_valid = verify_encoded_signature(
        public_key=challenge.signing_public_key,
        message=transcript,
        signature=proof.signing_proof,
    )

    exchange_valid = verify_exchange_proof(
        private_key=challenge.server_private_key,
        peer_public_key=challenge.exchange_public_key,
        nonce=challenge.nonce,
        transcript=transcript,
        exchange_proof=proof.exchange_proof,
    )

    if not (signing_valid and exchange_valid):
        raise InvalidProofError("Enrollment proof verification failed")

    if challenge.is_expired(current_time_ms()):
        raise ChallengeExpiredError("Challenge has expired")

    return True
