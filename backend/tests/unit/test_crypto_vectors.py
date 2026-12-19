import hmac
import json

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

import pytest

from backend.app.crypto.encoding import (
    b64url_decode,
)

from backend.app.crypto.identity import (
    derive_device_id_from_encoded_keys,
    decode_signing_public_key,
)

from backend.app.crypto.enrollment_proof import (
    build_enrollment_transcript,
    verify_encoded_signature,
    compute_exchange_proof,
)

from backend.app.crypto.jws import (
    verify_compact_jws,
    CREDENTIAL_TYPE,
)


@pytest.fixture(scope="module")
def vectors():
    path = Path(__file__).resolve().parents[1] / "fixtures" / "crypto_vectors.json"

    return json.loads(path.read_text(encoding="utf-8"))


def test_fixture_is_test_only(vectors):
    assert vectors["test_only"] is True


def test_device_fingerprint(vectors):
    identity = vectors["identity"]

    actual = derive_device_id_from_encoded_keys(
        identity["signing_public_key"],
        identity["exchange_public_key"],
    )

    assert actual == identity["device_id"]


def test_enrollment_transcript(vectors):
    data = vectors["enrollment"]

    actual = build_enrollment_transcript(
        challenge_id=data["challenge_id"],
        team_id=data["team_id"],
        device_id=data["device_id"],
        nonce=data["nonce"],
        server_x25519_public_key=data["server_x25519_public_key"],
    )

    assert actual == data["transcript"].encode("ascii")


def test_valid_signing_proof(vectors):
    data = vectors["enrollment"]

    assert (
        verify_encoded_signature(
            vectors["identity"]["signing_public_key"],
            data["transcript"].encode("ascii"),
            data["signing_proof"],
        )
        is True
    )


def test_invalid_signing_proof(vectors):
    data = vectors["enrollment"]

    assert (
        verify_encoded_signature(
            vectors["identity"]["signing_public_key"],
            data["transcript"].encode("ascii"),
            data["invalid_signing_proof"],
        )
        is False
    )


def test_valid_exchange_proof(vectors):
    data = vectors["enrollment"]

    actual = compute_exchange_proof(
        b64url_decode(data["shared_secret"]),
        data["nonce"],
        data["transcript"].encode("ascii"),
    )

    expected = b64url_decode(data["exchange_proof"])

    assert hmac.compare_digest(actual, expected)


def test_invalid_exchange_proof(vectors):
    data = vectors["enrollment"]

    actual = compute_exchange_proof(
        b64url_decode(data["shared_secret"]),
        data["nonce"],
        data["transcript"].encode("ascii"),
    )

    invalid = b64url_decode(data["invalid_exchange_proof"])

    assert not hmac.compare_digest(actual, invalid)


def test_signed_credential(vectors):
    data = vectors["credential"]

    raw_public_key = decode_signing_public_key(data["issuer_public_key"])

    issuer_public = Ed25519PublicKey.from_public_bytes(raw_public_key)

    payload = verify_compact_jws(
        data["credential_jws"],
        {data["issuer_kid"]: issuer_public},
        expected_type=CREDENTIAL_TYPE,
    )

    assert payload == data["expected_payload"]


def test_credential_device_binding(vectors):
    payload = vectors["credential"]["expected_payload"]

    identity = vectors["identity"]

    assert payload["device_id"] == identity["device_id"]

    assert payload["device_public_keys"]["s"] == identity["signing_public_key"]

    assert payload["device_public_keys"]["x"] == identity["exchange_public_key"]


def test_burmese_organization_name(vectors):
    payload = vectors["credential"]["expected_payload"]

    assert payload["organization_name"] == "မြန်မာ ကယ်ဆယ်ရေးအဖွဲ့"
