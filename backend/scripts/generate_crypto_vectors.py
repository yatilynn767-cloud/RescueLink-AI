"""Generate public test-only cryptographic fixtures."""

import json
import secrets

from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
)

from backend.app.crypto.identity import (
    derive_device_id,
)

from backend.app.crypto.enrollment_proof import (
    build_enrollment_transcript,
    generate_exchange_private_key,
    get_exchange_public_key,
    derive_shared_secret,
    compute_exchange_proof,
)

from backend.app.crypto.jws import (
    sign_compact_jws,
    CREDENTIAL_TYPE,
)


def generate_vectors():
    signing_private = Ed25519PrivateKey.generate()

    device_exchange_private = generate_exchange_private_key()

    server_exchange_private = generate_exchange_private_key()

    issuer_private = Ed25519PrivateKey.generate()

    signing_public = signing_private.public_key().public_bytes_raw()

    device_exchange_public = get_exchange_public_key(device_exchange_private)

    server_exchange_public = get_exchange_public_key(server_exchange_private)

    device_id = derive_device_id(
        signing_public,
        device_exchange_public,
    )

    challenge_id = str(uuid4())
    team_id = str(uuid4())

    nonce = b64url_encode(secrets.token_bytes(32))

    transcript = build_enrollment_transcript(
        challenge_id=challenge_id,
        team_id=team_id,
        device_id=device_id,
        nonce=nonce,
        server_x25519_public_key=b64url_encode(server_exchange_public),
    )

    signing_proof = signing_private.sign(transcript)

    shared_secret = derive_shared_secret(
        device_exchange_private,
        server_exchange_public,
    )

    exchange_proof = compute_exchange_proof(
        shared_secret,
        nonce,
        transcript,
    )

    issuer_kid = "test-issuer-001"

    payload = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "credential_id": str(uuid4()),
        "team_id": team_id,
        "organization_name": "မြန်မာ ကယ်ဆယ်ရေးအဖွဲ့",
        "device_id": device_id,
        "device_public_keys": {
            "s": b64url_encode(signing_public),
            "x": b64url_encode(device_exchange_public),
        },
        "coverage_township_ids": ["MM-AYY-MAUBIN"],
        "permissions": [
            "sos:receive",
            "sos:acknowledge",
            "sos:on_the_way",
            "sos:rescued",
        ],
        "issued_at_ms": 1798761600000,
        "not_before_ms": 1798761600000,
        "expires_at_ms": 1799366400000,
    }

    credential_jws = sign_compact_jws(
        payload,
        issuer_private,
        kid=issuer_kid,
        token_type=CREDENTIAL_TYPE,
    )

    invalid_signature = bytes([signing_proof[0] ^ 1]) + signing_proof[1:]

    invalid_exchange = bytes([exchange_proof[0] ^ 1]) + exchange_proof[1:]

    return {
        "fixture_version": 1,
        "test_only": True,
        "identity": {
            "device_id": device_id,
            "signing_public_key": b64url_encode(signing_public),
            "exchange_public_key": b64url_encode(device_exchange_public),
        },
        "enrollment": {
            "challenge_id": challenge_id,
            "team_id": team_id,
            "device_id": device_id,
            "nonce": nonce,
            "server_x25519_public_key": b64url_encode(server_exchange_public),
            "transcript": transcript.decode("ascii"),
            "signing_proof": b64url_encode(signing_proof),
            "exchange_proof": b64url_encode(exchange_proof),
            # Test-only intermediate value.
            "shared_secret": b64url_encode(shared_secret),
            "invalid_signing_proof": b64url_encode(invalid_signature),
            "invalid_exchange_proof": b64url_encode(invalid_exchange),
        },
        "credential": {
            "issuer_kid": issuer_kid,
            "issuer_public_key": b64url_encode(
                issuer_private.public_key().public_bytes_raw()
            ),
            "credential_jws": credential_jws,
            "expected_payload": payload,
        },
    }


def main():
    output_path = (
        Path(__file__).resolve().parents[1]
        / "tests"
        / "fixtures"
        / "crypto_vectors.json"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    if output_path.exists():
        raise FileExistsError(
            "Fixture already exists. " "Do not overwrite shared test vectors."
        )

    vectors = generate_vectors()

    output_path.write_text(
        json.dumps(
            vectors,
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print("Crypto test vectors generated successfully.")
    print(output_path)


if __name__ == "__main__":
    main()
