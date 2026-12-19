
import json
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.crypto.encoding import b64url_decode, b64url_encode
from app.crypto.identity import derive_device_id_from_encoded_keys
from app.crypto.enrollment_proof import (
    derive_shared_secret,
    derive_exchange_key,
    compute_exchange_proof,
    build_enrollment_transcript,
    verify_encoded_signature,
    verify_exchange_proof,
)
from app.crypto.jws import (
    verify_compact_jws,
    JWSValidationError,
    CREDENTIAL_TYPE,
    REVOCATION_TYPE,
    DIRECTORY_TYPE,
)
from app.crypto.root_trust import TrustedRoot
from app.crypto.trust_bundle import (
    verify_trust_bundle,
    resolve_operational_key,
    validate_bundle_version,
    TrustBundleError,
)
from app.schemas.team_directory import (
    validate_directory_claims,
)


@pytest.fixture(scope="module")
def vectors():
    path = (
        Path(__file__).resolve().parents[1]
        / "fixtures/offline_vectors.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def root(vectors):
    return TrustedRoot.from_encoded_key(
        kid=vectors["root"]["kid"],
        public_key=vectors["root"]["public_key"],
    )


@pytest.fixture
def trust(vectors, root):
    return verify_trust_bundle(
        vectors["trust"]["jws"],
        trusted_root=root,
        now_ms=vectors["verification_time_ms"],
    )


def verify_token(
    vectors,
    trust,
    token,
    kid,
    purpose,
    token_type,
):
    key = resolve_operational_key(
        trust,
        kid=kid,
        purpose=purpose,
        now_ms=vectors["verification_time_ms"],
    )

    return verify_compact_jws(
        token,
        {kid: key},
        expected_type=token_type,
    )


def test_fixture_is_test_only(vectors):
    assert vectors["test_only"] is True


def test_device_fingerprint(vectors):
    data = vectors["exchange"]

    assert derive_device_id_from_encoded_keys(
        data["device_signing_public_key"],
        data["device_public_key"],
    ) == data["device_id"]


def test_x25519_key_agreement(vectors):
    data = vectors["exchange"]

    device = X25519PrivateKey.from_private_bytes(
        b64url_decode(data["device_private_key"])
    )

    server = X25519PrivateKey.from_private_bytes(
        b64url_decode(data["server_private_key"])
    )

    assert b64url_encode(
        device.public_key().public_bytes_raw()
    ) == data["device_public_key"]

    assert b64url_encode(
        server.public_key().public_bytes_raw()
    ) == data["server_public_key"]

    left = derive_shared_secret(
        device,
        server.public_key().public_bytes_raw(),
    )

    right = derive_shared_secret(
        server,
        device.public_key().public_bytes_raw(),
    )

    assert left == right
    assert b64url_encode(left) == data["shared_secret"]


def test_invalid_x25519_peer(vectors):
    private_key = X25519PrivateKey.from_private_bytes(
        b64url_decode(
            vectors["exchange"]["device_private_key"]
        )
    )

    with pytest.raises(ValueError):
        derive_shared_secret(private_key, bytes(32))


def test_enrollment_transcript(vectors):
    data = vectors["exchange"]

    actual = build_enrollment_transcript(
        challenge_id=data["challenge_id"],
        team_id=data["team_id"],
        device_id=data["device_id"],
        nonce=data["nonce"],
        server_x25519_public_key=data[
            "server_public_key"
        ],
    )

    assert actual == data["transcript"].encode("ascii")


def test_hkdf_key(vectors):
    data = vectors["exchange"]

    key = derive_exchange_key(
        b64url_decode(data["shared_secret"]),
        data["nonce"],
    )

    assert b64url_encode(key) == data["exchange_key"]


def test_exchange_proof(vectors):
    data = vectors["exchange"]

    proof = compute_exchange_proof(
        b64url_decode(data["shared_secret"]),
        data["nonce"],
        data["transcript"].encode("ascii"),
    )

    assert b64url_encode(proof) == data["exchange_proof"]


def test_server_verifies_exchange_proof(vectors):
    data = vectors["exchange"]

    server = X25519PrivateKey.from_private_bytes(
        b64url_decode(data["server_private_key"])
    )

    assert verify_exchange_proof(
        server,
        data["device_public_key"],
        data["nonce"],
        data["transcript"].encode("ascii"),
        data["exchange_proof"],
    )


def test_signing_proof(vectors):
    data = vectors["exchange"]

    assert verify_encoded_signature(
        data["device_signing_public_key"],
        data["transcript"].encode("ascii"),
        data["signing_proof"],
    )


def test_root_signed_trust(vectors, trust):
    assert trust == vectors["trust"]["expected_payload"]


def test_credential_signature(vectors, trust):
    payload = verify_token(
        vectors,
        trust,
        vectors["credential"]["jws"],
        "test-credential-01",
        "credential",
        CREDENTIAL_TYPE,
    )

    assert payload == vectors["credential"]["expected_payload"]
    assert payload["device_id"] == vectors["exchange"]["device_id"]


def test_revocation_snapshot(vectors, trust):
    payload = verify_token(
        vectors,
        trust,
        vectors["revocation"]["jws"],
        "test-revocation-01",
        "revocation",
        REVOCATION_TYPE,
    )

    assert payload == vectors["revocation"]["expected_payload"]
    assert payload["revoked_credentials"] == []


def test_revoked_credential_membership(vectors, trust):
    payload = verify_token(
        vectors,
        trust,
        vectors["revocation"]["revoked_jws"],
        "test-revocation-01",
        "revocation",
        REVOCATION_TYPE,
    )

    credential_id = vectors["credential"][
        "expected_payload"
    ]["credential_id"]

    assert payload == vectors["revocation"]["revoked_payload"]
    assert credential_id in payload["revoked_credentials"]


def test_signed_directory(vectors, trust):
    payload = verify_token(
        vectors,
        trust,
        vectors["directory"]["jws"],
        "test-directory-01",
        "directory",
        DIRECTORY_TYPE,
    )

    validate_directory_claims(
        payload,
        now_ms=vectors["verification_time_ms"],
    )

    assert payload == vectors["directory"]["expected_payload"]

    device = payload["teams"][0]["devices"][0]

    credential = verify_token(
        vectors,
        trust,
        device["credential_jws"],
        "test-credential-01",
        "credential",
        CREDENTIAL_TYPE,
    )

    assert credential["device_id"] == device["device_id"]
    assert credential["team_id"] == payload["teams"][0]["team_id"]


def test_tampered_credential(vectors, trust):
    with pytest.raises(JWSValidationError):
        verify_token(
            vectors,
            trust,
            vectors["negative_cases"][
                "tampered_credential_jws"
            ],
            "test-credential-01",
            "credential",
            CREDENTIAL_TYPE,
        )


def test_tampered_trust(vectors, root):
    with pytest.raises(JWSValidationError):
        verify_trust_bundle(
            vectors["negative_cases"]["tampered_trust_jws"],
            trusted_root=root,
            now_ms=vectors["verification_time_ms"],
        )


def test_wrong_key_purpose(vectors, trust):
    with pytest.raises(TrustBundleError):
        resolve_operational_key(
            trust,
            kid="test-credential-01",
            purpose="revocation",
            now_ms=vectors["verification_time_ms"],
        )


def test_expired_trust(vectors, root):
    with pytest.raises(TrustBundleError):
        verify_trust_bundle(
            vectors["trust"]["jws"],
            trusted_root=root,
            now_ms=vectors["negative_cases"][
                "expired_trust_verification_time_ms"
            ],
        )


def test_credential_expiry_boundary(vectors, trust):
    payload = verify_token(
        vectors,
        trust,
        vectors["credential"]["jws"],
        "test-credential-01",
        "credential",
        CREDENTIAL_TYPE,
    )

    now = vectors["negative_cases"][
        "expired_credential_verification_time_ms"
    ]

    assert not (
        payload["not_before_ms"]
        <= now
        < payload["expires_at_ms"]
    )


def test_trust_rollback(vectors, root, trust):
    old_token = vectors["trust"]["rollback_jws"]

    old_claims = verify_trust_bundle(
        old_token,
        trusted_root=root,
        now_ms=vectors["verification_time_ms"],
    )

    with pytest.raises(TrustBundleError):
        validate_bundle_version(
            incoming_version=old_claims["version"],
            incoming_token=old_token,
            current_version=trust["version"],
            current_token=vectors["trust"]["jws"],
        )
