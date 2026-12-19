"""Independent device enrollment challenge generation."""

import hmac
import secrets
import time

from dataclasses import dataclass, field
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from backend.app.crypto.encoding import b64url_encode

from backend.app.crypto.identity import (
    decode_signing_public_key,
    decode_exchange_public_key,
    derive_device_id,
)

from backend.app.crypto.enrollment_proof import (
    generate_exchange_private_key,
    get_exchange_public_key,
    derive_shared_secret,
    build_enrollment_transcript,
)

CHALLENGE_TTL_MS = 5 * 60 * 1000

NONCE_LENGTH = 32

VALID_PURPOSES = frozenset({"enroll", "renew"})


@dataclass(frozen=True, slots=True)
class EnrollmentChallenge:

    challenge_id: str
    member_id: str
    team_id: str
    device_id: str

    signing_public_key: str
    exchange_public_key: str

    purpose: str

    nonce: str
    server_x25519_public_key: str

    created_at_ms: int
    expires_at_ms: int

    server_private_key: X25519PrivateKey = field(
        repr=False,
        compare=False,
    )

    def to_public_response(self) -> dict:
        """Return only fields permitted in the API response."""

        return {
            "challenge_id": self.challenge_id,
            "team_id": self.team_id,
            "device_id": self.device_id,
            "nonce": self.nonce,
            "server_x25519_public_key": self.server_x25519_public_key,
            "expires_at_ms": self.expires_at_ms,
        }

    def transcript(self) -> bytes:
        """Construct the exact enrollment transcript."""

        return build_enrollment_transcript(
            challenge_id=self.challenge_id,
            team_id=self.team_id,
            device_id=self.device_id,
            nonce=self.nonce,
            server_x25519_public_key=(self.server_x25519_public_key),
        )

    def is_expired(
        self,
        now_ms: int | None = None,
    ) -> bool:

        if now_ms is None:
            now_ms = current_time_ms()

        return now_ms >= self.expires_at_ms


def current_time_ms() -> int:
    """Return Unix time in milliseconds."""

    return time.time_ns() // 1_000_000


def validate_uuid(value: str, name: str) -> str:
    """Require a canonical lowercase UUID string."""

    if not isinstance(value, str):
        raise ValueError(f"Invalid {name}")

    try:
        parsed = UUID(value)

    except ValueError as exc:
        raise ValueError(f"Invalid {name}") from exc

    if str(parsed) != value:
        raise ValueError(f"Invalid {name}")

    return value


def create_enrollment_challenge(
    *,
    member_id: str,
    team_id: str,
    device_id: str,
    signing_public_key: str,
    exchange_public_key: str,
    purpose: str,
) -> EnrollmentChallenge:
    """
    Create a challenge after the caller has authenticated
    the member and checked current team authorization.

    This function does not perform database authorization.
    """

    validate_uuid(member_id, "member_id")
    validate_uuid(team_id, "team_id")

    if not isinstance(purpose, str) or purpose not in VALID_PURPOSES:
        raise ValueError("Invalid enrollment purpose")

    raw_signing_key = decode_signing_public_key(signing_public_key)

    raw_exchange_key = decode_exchange_public_key(exchange_public_key)

    expected_device_id = derive_device_id(
        raw_signing_key,
        raw_exchange_key,
    )

    if (
        not isinstance(device_id, str)
        or not device_id.isascii()
        or not hmac.compare_digest(
            device_id,
            expected_device_id,
        )
    ):
        raise ValueError("Device fingerprint mismatch")

    challenge_id = str(uuid4())

    nonce = b64url_encode(secrets.token_bytes(NONCE_LENGTH))

    server_private_key = generate_exchange_private_key()

    # Reject invalid or low-order device exchange keys.
    derive_shared_secret(
        server_private_key,
        raw_exchange_key,
    )

    server_public_key = b64url_encode(get_exchange_public_key(server_private_key))

    created_at_ms = current_time_ms()

    expires_at_ms = created_at_ms + CHALLENGE_TTL_MS

    return EnrollmentChallenge(
        challenge_id=challenge_id,
        member_id=member_id,
        team_id=team_id,
        device_id=expected_device_id,
        signing_public_key=signing_public_key,
        exchange_public_key=exchange_public_key,
        purpose=purpose,
        nonce=nonce,
        server_x25519_public_key=server_public_key,
        created_at_ms=created_at_ms,
        expires_at_ms=expires_at_ms,
        server_private_key=server_private_key,
    )
