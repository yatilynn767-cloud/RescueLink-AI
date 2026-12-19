"""Device enrollment state transition rules."""

from enum import StrEnum


class EnrollmentStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class InvalidEnrollmentTransition(ValueError):
    """Invalid enrollment state transition."""


def parse_enrollment_status(
    value: str,
) -> EnrollmentStatus:

    if not isinstance(value, str):
        raise InvalidEnrollmentTransition("Invalid enrollment status")

    try:
        return EnrollmentStatus(value)

    except ValueError as exc:
        raise InvalidEnrollmentTransition("Unknown enrollment status") from exc


def validate_enrollment_transition(
    current_status: str,
    requested_status: str,
) -> EnrollmentStatus:

    current = parse_enrollment_status(current_status)

    requested = parse_enrollment_status(requested_status)

    if current != EnrollmentStatus.PENDING:
        raise InvalidEnrollmentTransition("Enrollment has already been decided")

    if requested not in {
        EnrollmentStatus.APPROVED,
        EnrollmentStatus.REJECTED,
    }:
        raise InvalidEnrollmentTransition("Invalid enrollment decision")

    return requested


def is_terminal_status(status: str) -> bool:

    parsed = parse_enrollment_status(status)

    return parsed in {
        EnrollmentStatus.APPROVED,
        EnrollmentStatus.REJECTED,
    }


def validate_decision_reason(reason: str) -> str:

    if not isinstance(reason, str):
        raise ValueError("Reason must be a string")

    reason = reason.strip()

    if not reason:
        raise ValueError("Decision reason is required")

    if len(reason) > 2000:
        raise ValueError("Decision reason is too long")

    if "\x00" in reason:
        raise ValueError("Invalid decision reason")

    return reason
