import pytest

from backend.app.services.enrollment_status import (
    EnrollmentStatus,
    InvalidEnrollmentTransition,
    parse_enrollment_status,
    validate_enrollment_transition,
    is_terminal_status,
    validate_decision_reason,
)


@pytest.mark.parametrize(
    "status",
    ["pending", "approved", "rejected"],
)
def test_valid_status(status):

    assert parse_enrollment_status(status).value == status


@pytest.mark.parametrize(
    "status",
    ["", "unknown", "APPROVED", None, 123, []],
)
def test_invalid_status(status):

    with pytest.raises(InvalidEnrollmentTransition):
        parse_enrollment_status(status)


@pytest.mark.parametrize(
    "decision",
    ["approved", "rejected"],
)
def test_valid_transition(decision):

    assert validate_enrollment_transition(
        "pending",
        decision,
    ) == EnrollmentStatus(decision)


@pytest.mark.parametrize(
    "current,requested",
    [
        ("pending", "pending"),
        ("approved", "pending"),
        ("approved", "approved"),
        ("approved", "rejected"),
        ("rejected", "pending"),
        ("rejected", "approved"),
        ("rejected", "rejected"),
        ("unknown", "approved"),
        ("pending", "unknown"),
    ],
)
def test_invalid_transition(current, requested):

    with pytest.raises(InvalidEnrollmentTransition):

        validate_enrollment_transition(
            current,
            requested,
        )


@pytest.mark.parametrize(
    "status,expected",
    [
        ("pending", False),
        ("approved", True),
        ("rejected", True),
    ],
)
def test_terminal_status(status, expected):

    assert is_terminal_status(status) is expected


def test_valid_reason():

    assert (
        validate_decision_reason("Device ownership verified.")
        == "Device ownership verified."
    )


def test_reason_whitespace():

    assert validate_decision_reason("  Verified  ") == "Verified"


def test_burmese_reason():

    reason = "စက်ပစ္စည်းကို စစ်ဆေးပြီးပါပြီ။"

    assert validate_decision_reason(reason) == reason


@pytest.mark.parametrize(
    "reason",
    ["", "   ", None, 123, [], "x" * 2001, "a\x00b"],
)
def test_invalid_reason(reason):

    with pytest.raises(ValueError):
        validate_decision_reason(reason)
