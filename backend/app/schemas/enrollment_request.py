"""Validation of device enrollment request payloads."""

import hmac

from dataclasses import dataclass

from backend.app.crypto.identity import (
    decode_signing_public_key,
    decode_exchange_public_key,
    derive_device_id,
)

from backend.app.services.enrollment_challenge import (
    validate_uuid,
    VALID_PURPOSES,
)


class EnrollmentValidationError(ValueError):
    """Raised when enrollment request data is invalid."""


REQUIRED_FIELDS = frozenset(
    {
        "team_id",
        "device_id",
        "device_public_keys",
        "purpose",
    }
)


REQUIRED_KEY_FIELDS = frozenset(
    {
        "s",
        "x",
    }
)


@dataclass(frozen=True, slots=True)
class EnrollmentRequest:

    team_id: str
    device_id: str
    signing_public_key: str
    exchange_public_key: str
    purpose: str

    def to_challenge_arguments(
        self,
        *,
        authenticated_member_id: str,
    ) -> dict:

        return {
            "member_id": authenticated_member_id,
            "team_id": self.team_id,
            "device_id": self.device_id,
            "signing_public_key": self.signing_public_key,
            "exchange_public_key": self.exchange_public_key,
            "purpose": self.purpose,
        }


def require_string(
    value: object,
    field_name: str,
) -> str:

    if not isinstance(value, str):
        raise EnrollmentValidationError(f"{field_name} must be a string")

    if not value:
        raise EnrollmentValidationError(f"{field_name} cannot be empty")

    return value


def validate_enrollment_request(
    payload: object,
) -> EnrollmentRequest:

    if not isinstance(payload, dict):
        raise EnrollmentValidationError("Request must be a JSON object")

    if set(payload) != REQUIRED_FIELDS:
        raise EnrollmentValidationError("Invalid enrollment request fields")

    team_id = require_string(
        payload["team_id"],
        "team_id",
    )

    device_id = require_string(
        payload["device_id"],
        "device_id",
    )

    purpose = require_string(
        payload["purpose"],
        "purpose",
    )

    try:
        validate_uuid(team_id, "team_id")

    except ValueError as exc:
        raise EnrollmentValidationError("Invalid team ID") from exc

    if purpose not in VALID_PURPOSES:
        raise EnrollmentValidationError("Invalid enrollment purpose")

    if len(device_id) != 64 or any(
        char not in "0123456789abcdef" for char in device_id
    ):
        raise EnrollmentValidationError("Invalid device fingerprint format")

    public_keys = payload["device_public_keys"]

    if not isinstance(public_keys, dict):
        raise EnrollmentValidationError("device_public_keys must be an object")

    if set(public_keys) != REQUIRED_KEY_FIELDS:
        raise EnrollmentValidationError("Invalid public key fields")

    signing_key = require_string(
        public_keys["s"],
        "signing public key",
    )

    exchange_key = require_string(
        public_keys["x"],
        "exchange public key",
    )

    try:
        raw_signing_key = decode_signing_public_key(signing_key)

        raw_exchange_key = decode_exchange_public_key(exchange_key)

    except (ValueError, TypeError) as exc:
        raise EnrollmentValidationError("Invalid device public keys") from exc

    expected_device_id = derive_device_id(
        raw_signing_key,
        raw_exchange_key,
    )

    if not hmac.compare_digest(
        device_id,
        expected_device_id,
    ):
        raise EnrollmentValidationError("Device fingerprint mismatch")

    return EnrollmentRequest(
        team_id=team_id,
        device_id=device_id,
        signing_public_key=signing_key,
        exchange_public_key=exchange_key,
        purpose=purpose,
    )
