import base64
import hashlib
import json
import time
import uuid

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.core.errors import APIError
from app.services.sos_intake import verify_sos_created_event


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def now_ms():
    return int(time.time() * 1000)


def make_event(with_location=False):
    private_key = Ed25519PrivateKey.generate()

    signing_public = private_key.public_key().public_bytes_raw()

    exchange_public = (
        X25519PrivateKey.generate()
        .public_key()
        .public_bytes_raw()
    )

    device_id = hashlib.sha256(
        signing_public + exchange_public
    ).hexdigest()

    event_id = uuid.uuid4().hex

    data = {
        "input_type": "one_touch",
        "language": "my",
    }

    if with_location:
        data["location"] = {
            "latitude": 16.84,
            "longitude": 96.15,
            "accuracy_m": 10.0,
            "captured_at_ms": now_ms(),
        }

    payload = {
        "schema_version": 2,
        "event_type": "sos_created",
        "event_id": event_id,
        "sos_id": event_id,
        "actor_device_id": device_id,
        "actor_public_keys": {
            "s": b64(signing_public),
            "x": b64(exchange_public),
        },
        "reported_at_ms": now_ms(),
        "data": data,
    }

    return private_key, payload


def sign_event(
    private_key,
    payload,
    *,
    token_type="rescuelink-event+jws",
    algorithm="Ed25519",
    kid=None,
    raw_payload=None,
):
    header = {
        "alg": algorithm,
        "typ": token_type,
        "kid": kid or payload["actor_device_id"],
    }

    header_bytes = json.dumps(
        header, separators=(",", ":")
    ).encode("utf-8")

    payload_bytes = (
        raw_payload
        if raw_payload is not None
        else json.dumps(
            payload, separators=(",", ":")
        ).encode("utf-8")
    )

    signing_input = (
        b64(header_bytes) + "." + b64(payload_bytes)
    )

    signature = private_key.sign(
        signing_input.encode("ascii")
    )

    return signing_input + "." + b64(signature)


@pytest.mark.parametrize("with_location", [False, True])
def test_valid_signed_sos(with_location):
    key, payload = make_event(with_location)

    event = verify_sos_created_event(
        sign_event(key, payload)
    )

    assert event.event_id == payload["event_id"]
    assert event.sos_id == payload["sos_id"]
    assert event.actor_device_id == payload["actor_device_id"]
    assert event.data.input_type == "one_touch"

    if with_location:
        assert event.data.location.latitude == 16.84
        assert event.data.location.longitude == 96.15
    else:
        assert event.data.location is None


def test_invalid_signature():
    key, payload = make_event()

    wrong_key = Ed25519PrivateKey.generate()

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(wrong_key, payload)
        )


def test_tampered_payload():
    key, payload = make_event()

    token = sign_event(key, payload)

    header, _, signature = token.split(".")

    payload["data"]["language"] = "en"

    changed_payload = b64(
        json.dumps(payload).encode("utf-8")
    )

    tampered = (
        header + "." + changed_payload + "." + signature
    )

    with pytest.raises(APIError):
        verify_sos_created_event(tampered)


def test_invalid_device_fingerprint():
    key, payload = make_event()

    payload["actor_device_id"] = "0" * 64

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


@pytest.mark.parametrize(
    "token",
    [
        "",
        "invalid",
        "a.b",
        "a.b.c.d",
        "a..c",
        "a.b.c",
    ],
)
def test_malformed_jws(token):
    with pytest.raises(APIError):
        verify_sos_created_event(token)


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", 1),
        ("event_type", "rescue_status_updated"),
        ("event_id", "invalid"),
        ("sos_id", "invalid"),
        ("reported_at_ms", 0),
    ],
)
def test_invalid_event_fields(field, value):
    key, payload = make_event()

    payload[field] = value

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


def test_event_id_sos_id_mismatch():
    key, payload = make_event()

    payload["sos_id"] = uuid.uuid4().hex

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("latitude", 91),
        ("latitude", -91),
        ("longitude", 181),
        ("longitude", -181),
        ("accuracy_m", -1),
        ("accuracy_m", 100001),
        ("captured_at_ms", 0),
    ],
)
def test_invalid_location(field, value):
    key, payload = make_event(True)

    payload["data"]["location"][field] = value

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


def test_future_event_timestamp():
    key, payload = make_event()

    payload["reported_at_ms"] = now_ms() + 3600000

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


def test_future_location_timestamp():
    key, payload = make_event(True)

    payload["data"]["location"]["captured_at_ms"] = (
        now_ms() + 3600000
    )

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


def test_duplicate_json_keys():
    key, payload = make_event()

    raw = json.dumps(
        payload, separators=(",", ":")
    ).encode("utf-8")

    raw = b'{"schema_version":2,' + raw[1:]

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload, raw_payload=raw)
        )


def test_wrong_token_type():
    key, payload = make_event()

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(
                key,
                payload,
                token_type="rescuelink-trust+jws",
            )
        )


def test_wrong_algorithm():
    key, payload = make_event()

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(
                key,
                payload,
                algorithm="none",
            )
        )


def test_wrong_kid():
    key, payload = make_event()

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(
                key,
                payload,
                kid="f" * 64,
            )
        )


def test_unknown_payload_field():
    key, payload = make_event()

    payload["unexpected"] = True

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


def test_unknown_data_field():
    key, payload = make_event()

    payload["data"]["unexpected"] = True

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )


@pytest.mark.parametrize(
    "metadata",
    [
        {"township_source": "manual"},
        {"township_id": "TEST", "township_source": "gps"},
        {"boundary_dataset_version": "test-v1"},
    ],
)
def test_invalid_township_metadata(metadata):
    key, payload = make_event()

    payload["data"].update(metadata)

    with pytest.raises(APIError):
        verify_sos_created_event(
            sign_event(key, payload)
        )
