import re

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID


class RevocationValidationError(ValueError):
    pass


class RevocationTarget(StrEnum):

    CREDENTIAL = "credential"

    DEVICE = "device"

    ISSUER_KEY = "issuer_key"

    TEAM = "team"


@dataclass(frozen=True, slots=True)
class RevocationRequest:

    target_type: RevocationTarget

    target_id: str

    reason: str


def validate_uuid(value: str) -> str:

    try:

        parsed = UUID(value)

    except (ValueError, TypeError, AttributeError) as exc:

        raise RevocationValidationError("Invalid target UUID") from exc

    if str(parsed) != value:

        raise RevocationValidationError("Target UUID must be canonical")

    return value


def validate_revocation_request(
    payload: dict,
) -> RevocationRequest:

    required_fields = {
        "target_type",
        "target_id",
        "reason",
    }

    if not isinstance(payload, dict) or set(payload) != required_fields:
        raise RevocationValidationError("Invalid revocation request fields")

    try:

        target_type = RevocationTarget(payload["target_type"])

    except (ValueError, TypeError) as exc:

        raise RevocationValidationError("Unsupported revocation target") from exc

    target_id = payload["target_id"]

    if not isinstance(target_id, str) or not target_id:
        raise RevocationValidationError("Invalid target ID")

    if target_type in {
        RevocationTarget.CREDENTIAL,
        RevocationTarget.TEAM,
    }:

        validate_uuid(target_id)

    elif target_type == RevocationTarget.DEVICE:

        if not re.fullmatch(
            r"[0-9a-f]{64}",
            target_id,
        ):
            raise RevocationValidationError("Invalid device fingerprint")

    elif target_type == RevocationTarget.ISSUER_KEY:

        if not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}",
            target_id,
        ):
            raise RevocationValidationError("Invalid issuer key ID")

    reason = payload["reason"]

    if not isinstance(reason, str):

        raise RevocationValidationError("Reason must be a string")

    reason = reason.strip()

    if not reason or len(reason) > 2000 or "\x00" in reason:
        raise RevocationValidationError("Invalid revocation reason")

    return RevocationRequest(
        target_type=target_type,
        target_id=target_id,
        reason=reason,
    )
