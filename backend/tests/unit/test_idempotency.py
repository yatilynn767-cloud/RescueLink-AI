
from app.services.idempotency import (
    calculate_request_hash,
)


def test_request_hash_is_deterministic():

    payload = {
        "decision": "approved",
        "reason": "Verified",
    }

    assert (
        calculate_request_hash(payload)
        == calculate_request_hash(payload)
    )


def test_request_hash_ignores_object_key_order():

    first = {
        "decision": "approved",
        "reason": "Verified",
    }

    second = {
        "reason": "Verified",
        "decision": "approved",
    }

    assert (
        calculate_request_hash(first)
        == calculate_request_hash(second)
    )


def test_different_request_has_different_hash():

    first = {
        "decision": "approved"
    }

    second = {
        "decision": "rejected"
    }

    assert (
        calculate_request_hash(first)
        != calculate_request_hash(second)
    )


def test_resource_identity_changes_hash():

    first = {
        "application_id": "application-a",
        "decision": "approved",
    }

    second = {
        "application_id": "application-b",
        "decision": "approved",
    }

    assert (
        calculate_request_hash(first)
        != calculate_request_hash(second)
    )


def test_request_hash_is_sha256():

    result = calculate_request_hash(
        {"decision": "approved"}
    )

    assert len(result) == 64

    assert all(
        char in "0123456789abcdef"
        for char in result
    )


def test_unicode_request_hash():

    payload = {
        "reason": "စစ်ဆေးပြီး အတည်ပြုသည်"
    }

    assert (
        calculate_request_hash(payload)
        == calculate_request_hash(payload)
    )
