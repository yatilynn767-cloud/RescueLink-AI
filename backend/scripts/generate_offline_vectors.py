
import json
from copy import deepcopy
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.crypto.encoding import b64url_encode, b64url_decode
from app.crypto.identity import derive_device_id
from app.crypto.enrollment_proof import (
    derive_shared_secret,
    derive_exchange_key,
    compute_exchange_proof,
    build_enrollment_transcript,
)
from app.crypto.jws import (
    sign_compact_jws,
    TRUST_TYPE,
    CREDENTIAL_TYPE,
    REVOCATION_TYPE,
    DIRECTORY_TYPE,
)


BACKEND_DIR = Path(__file__).resolve().parents[1]
OUTPUT = BACKEND_DIR / "tests/fixtures/offline_vectors.json"

DAY = 86400000
NOW = 1798761600000

TEAM_ID = "10000000-0000-4000-8000-000000000001"
CREDENTIAL_ID = "20000000-0000-4000-8000-000000000001"
CHALLENGE_ID = "30000000-0000-4000-8000-000000000001"

TOWNSHIP_ID = "TEST-TOWNSHIP-001"
ORGANIZATION = "မြန်မာ ကယ်ဆယ်ရေးအဖွဲ့"


def ed_key(number):
    # Deterministic test-only key.
    return Ed25519PrivateKey.from_private_bytes(
        bytes([number]) * 32
    )


def public_bytes(key):
    return key.public_key().public_bytes_raw()


def encoded_public(key):
    return b64url_encode(public_bytes(key))


def tamper_signature(token):
    header, payload, signature = token.split(".")
    raw = bytearray(b64url_decode(signature))
    raw[0] ^= 1

    return ".".join([
        header,
        payload,
        b64url_encode(bytes(raw)),
    ])


def build_vectors():
    root = ed_key(1)
    credential_key = ed_key(2)
    revocation_key = ed_key(3)
    directory_key = ed_key(4)
    device_signing = ed_key(5)

    device_seed = bytes([6]) * 32
    server_seed = bytes([7]) * 32

    device_exchange = X25519PrivateKey.from_private_bytes(
        device_seed
    )
    server_exchange = X25519PrivateKey.from_private_bytes(
        server_seed
    )

    device_id = derive_device_id(
        public_bytes(device_signing),
        public_bytes(device_exchange),
    )

    nonce = b64url_encode(bytes([8]) * 32)

    transcript = build_enrollment_transcript(
        challenge_id=CHALLENGE_ID,
        team_id=TEAM_ID,
        device_id=device_id,
        nonce=nonce,
        server_x25519_public_key=encoded_public(
            server_exchange
        ),
    )

    shared_secret = derive_shared_secret(
        device_exchange,
        public_bytes(server_exchange),
    )

    exchange_key = derive_exchange_key(
        shared_secret,
        nonce,
    )

    exchange_proof = compute_exchange_proof(
        shared_secret,
        nonce,
        transcript,
    )

    operational_keys = [
        ("test-credential-01", "credential", credential_key),
        ("test-revocation-01", "revocation", revocation_key),
        ("test-directory-01", "directory", directory_key),
    ]

    trust_claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 2,
        "issued_at_ms": NOW,
        "expires_at_ms": NOW + 30 * DAY,
        "keys": [
            {
                "kid": kid,
                "purpose": purpose,
                "public_key": encoded_public(key),
                "not_before_ms": NOW,
                "expires_at_ms": NOW + 30 * DAY,
            }
            for kid, purpose, key in operational_keys
        ],
    }

    trust_jws = sign_compact_jws(
        trust_claims,
        root,
        kid="test-root-01",
        token_type=TRUST_TYPE,
    )

    old_trust_claims = deepcopy(trust_claims)
    old_trust_claims["version"] = 1

    old_trust_jws = sign_compact_jws(
        old_trust_claims,
        root,
        kid="test-root-01",
        token_type=TRUST_TYPE,
    )

    credential_claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "credential_id": CREDENTIAL_ID,
        "team_id": TEAM_ID,
        "organization_name": ORGANIZATION,
        "device_id": device_id,
        "device_public_keys": {
            "s": encoded_public(device_signing),
            "x": encoded_public(device_exchange),
        },
        "coverage_township_ids": [TOWNSHIP_ID],
        "permissions": [
            "sos:receive",
            "sos:acknowledge",
            "sos:on_the_way",
            "sos:rescued",
        ],
        "issued_at_ms": NOW,
        "not_before_ms": NOW,
        "expires_at_ms": NOW + DAY,
    }

    credential_jws = sign_compact_jws(
        credential_claims,
        credential_key,
        kid="test-credential-01",
        token_type=CREDENTIAL_TYPE,
    )

    revocation_claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": NOW,
        "expires_at_ms": NOW + 7 * DAY,
        "revoked_credentials": [],
        "revoked_devices": [],
        "revoked_issuer_kids": [],
        "revoked_teams": [],
        "suspended_teams": [],
    }

    revocation_jws = sign_compact_jws(
        revocation_claims,
        revocation_key,
        kid="test-revocation-01",
        token_type=REVOCATION_TYPE,
    )

    revoked_claims = deepcopy(revocation_claims)
    revoked_claims["version"] = 2
    revoked_claims["revoked_credentials"] = [
        CREDENTIAL_ID
    ]

    revoked_jws = sign_compact_jws(
        revoked_claims,
        revocation_key,
        kid="test-revocation-01",
        token_type=REVOCATION_TYPE,
    )

    directory_claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": NOW,
        "expires_at_ms": NOW + DAY,
        "boundary_dataset_version": "test-v1",
        "teams": [
            {
                "team_id": TEAM_ID,
                "organization_name": ORGANIZATION,
                "coverage_township_ids": [TOWNSHIP_ID],
                "resources": ["ambulance"],
                "availability": "available",
                "availability_reported_at_ms": NOW,
                "devices": [
                    {
                        "device_id": device_id,
                        "credential_jws": credential_jws,
                    }
                ],
            }
        ],
    }

    directory_jws = sign_compact_jws(
        directory_claims,
        directory_key,
        kid="test-directory-01",
        token_type=DIRECTORY_TYPE,
    )

    return {
        "fixture_version": 1,
        "test_only": True,
        "verification_time_ms": NOW + 1000,
        "root": {
            "kid": "test-root-01",
            "public_key": encoded_public(root),
        },
        "exchange": {
            "device_private_key": b64url_encode(device_seed),
            "server_private_key": b64url_encode(server_seed),
            "device_public_key": encoded_public(device_exchange),
            "server_public_key": encoded_public(server_exchange),
            "device_signing_public_key": encoded_public(device_signing),
            "device_id": device_id,
            "team_id": TEAM_ID,
            "challenge_id": CHALLENGE_ID,
            "nonce": nonce,
            "transcript": transcript.decode("ascii"),
            "shared_secret": b64url_encode(shared_secret),
            "exchange_key": b64url_encode(exchange_key),
            "exchange_proof": b64url_encode(exchange_proof),
            "signing_proof": b64url_encode(
                device_signing.sign(transcript)
            ),
        },
        "trust": {
            "jws": trust_jws,
            "expected_payload": trust_claims,
            "rollback_jws": old_trust_jws,
        },
        "credential": {
            "jws": credential_jws,
            "expected_payload": credential_claims,
        },
        "revocation": {
            "jws": revocation_jws,
            "expected_payload": revocation_claims,
            "revoked_jws": revoked_jws,
            "revoked_payload": revoked_claims,
        },
        "directory": {
            "jws": directory_jws,
            "expected_payload": directory_claims,
        },
        "negative_cases": {
            "tampered_credential_jws": tamper_signature(
                credential_jws
            ),
            "tampered_trust_jws": tamper_signature(
                trust_jws
            ),
            "expired_credential_verification_time_ms": (
                credential_claims["expires_at_ms"]
            ),
            "expired_trust_verification_time_ms": (
                trust_claims["expires_at_ms"]
            ),
        },
    }


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    OUTPUT.write_text(
        json.dumps(
            build_vectors(),
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )

    print(f"Generated: {OUTPUT}")
    print("TEST-ONLY FIXTURE")


if __name__ == "__main__":
    main()

