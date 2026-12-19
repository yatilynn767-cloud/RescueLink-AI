import secrets

from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from fastapi.testclient import TestClient
from sqlalchemy import text, select

from app.main import app
from app.core.config import get_settings
from app.core.security import hash_password
from app.db.session import SessionLocal

from app.models.administration import AdminUser
from app.models.credentials import IssuerKey
from app.models.offline_security import SignedSnapshot

from app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)
from app.crypto.root_trust import TrustedRoot
from app.crypto.signing_context import signing_key_provider
from app.crypto.jws import TRUST_TYPE, sign_compact_jws
from app.crypto.trust_bundle import (
    TRUST_ISSUER,
    TRUST_SCHEMA_VERSION,
    current_time_ms,
    verify_trust_bundle,
)
from app.crypto.enrollment_proof import (
    build_enrollment_transcript,
    derive_shared_secret_from_encoded_key,
    compute_exchange_proof,
)

from app.services.issuer_key_management import (
    IssuerKeyManagementService,
)
from app.services.trust_bundle_publication import (
    TrustBundlePublicationService,
)
from app.services.publication_worker import PublicationWorker


def test_combined_credential_lifecycle(monkeypatch):

    settings = get_settings()

    assert settings.app_env == "testing"
    assert settings.database_name == "rescuelink_test"

    suffix = uuid4().hex

    township_id = f"E2E-{suffix}"

    admin_email = f"admin-{suffix}@example.com"
    member_email = f"member-{suffix}@example.com"

    password = secrets.token_urlsafe(32)

    root_private = Ed25519PrivateKey.generate()

    root = TrustedRoot(
        kid=f"test-root-{suffix}",
        public_key=root_private.public_key().public_bytes_raw(),
    )

    monkeypatch.setenv(
        "RESCUELINK_ROOT_KID",
        root.kid,
    )

    monkeypatch.setenv(
        "RESCUELINK_ROOT_PUBLIC_KEY",
        b64url_encode(root.public_key),
    )

    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "0",
    )

    keys = []
    public_keys = {}

    def to_ms(value):
        return int(value.timestamp() * 1000)

    def check(response, expected, stage):
        assert response.status_code == expected, (
            f"{stage}: HTTP {response.status_code}; "
            f"{response.text[:300] if response.status_code >= 400 else ''}"
        )

        print(f"[PASS] {stage}")

        return response.json()

    # 1. Initialize test database resources.

    with SessionLocal() as db:

        assert db.scalar(
            text("SELECT current_database()")
        ) == "rescuelink_test"

        assert db.scalar(
            select(IssuerKey.kid).limit(1)
        ) is None, "Use a dedicated empty lifecycle database"

        assert db.scalar(
            select(SignedSnapshot.version).limit(1)
        ) is None, "Existing snapshots detected"

        admin = AdminUser(
            email=admin_email,
            display_name="E2E Test Administrator",
            password_hash=hash_password(password),
            role="super_admin",
            is_active=True,
        )

        db.add(admin)

        db.execute(
            text("""
                INSERT INTO townships (
                    township_id,
                    name,
                    boundary,
                    dataset_version,
                    source
                )
                VALUES (
                    :township_id,
                    'E2E Test Township',
                    ST_GeomFromText(
                        'POLYGON((96 16,97 16,97 17,96 17,96 16))'
                    ),
                    'e2e-test',
                    'synthetic-test-data'
                )
            """),
            {"township_id": township_id},
        )

        db.commit()

        manager = IssuerKeyManagementService(
            db,
            signing_key_provider,
        )

        for purpose in (
            "credential",
            "revocation",
            "directory",
        ):

            key = manager.generate_development_key(
                purpose=purpose,
                development_mode=True,
                kid=f"test-{purpose}-{suffix}",
            )

            public_keys[key.kid] = bytes(key.public_key)

            keys.append({
                "kid": key.kid,
                "purpose": key.purpose,
                "public_key": b64url_encode(key.public_key),
                "not_before_ms": to_ms(key.not_before),
                "expires_at_ms": to_ms(key.expires_at),
            })

        now = current_time_ms()

        claims = {
            "schema_version": TRUST_SCHEMA_VERSION,
            "issuer": TRUST_ISSUER,
            "version": 1,
            "issued_at_ms": now,
            "expires_at_ms": now + int(
                timedelta(days=30).total_seconds() * 1000
            ),
            "keys": keys,
        }

        trust_token = sign_compact_jws(
            claims,
            root_private,
            kid=root.kid,
            token_type=TRUST_TYPE,
        )

        verify_trust_bundle(
            trust_token,
            trusted_root=root,
        )

        TrustBundlePublicationService(
            db,
            root,
        ).publish(trust_token)

    print("[PASS] Root, operational keys and trust bundle")

    # 2. Start application in the same Python process.

    with TestClient(app) as client:

        prefix = "/api/v1"

        def post(path, payload, headers=None):
            return client.post(
                prefix + path,
                json=payload,
                headers=headers,
            )

        def get(path, headers=None):
            return client.get(
                prefix + path,
                headers=headers,
            )

        admin_login = check(
            post(
                "/auth/admin/login",
                {
                    "email": admin_email,
                    "password": password,
                },
            ),
            200,
            "Admin login",
        )

        admin_headers = {
            "Authorization": (
                f"Bearer {admin_login['access_token']}"
            ),
        }

        application = check(
            post(
                "/team-applications",
                {
                    "organization_name": "E2E Rescue Team",
                    "requested_township_ids": [
                        township_id,
                    ],
                    "person_in_charge": {
                        "name": "Test Coordinator",
                        "email": member_email,
                        "phone": "000000000",
                    },
                },
            ),
            201,
            "Team application",
        )

        application_id = application["application_id"]

        decision = check(
            post(
                f"/admin/team-applications/{application_id}/decision",
                {
                    "decision": "approved",
                    "approved_township_ids": [
                        township_id,
                    ],
                    "reason": "E2E test approval",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            200,
            "Team approval",
        )

        team_id = decision["team_id"]

        check(
            post(
                f"/admin/teams/{team_id}/members",
                {
                    "email": member_email,
                    "display_name": "E2E Test Member",
                    "password": password,
                    "role": "member",
                },
                admin_headers,
            ),
            201,
            "Team member creation",
        )

        member_login = check(
            post(
                "/auth/member/login",
                {
                    "email": member_email,
                    "password": password,
                },
            ),
            200,
            "Member login",
        )

        member_headers = {
            "Authorization": (
                f"Bearer {member_login['access_token']}"
            ),
        }

        # 3. Generate real device identity.

        signing_private = Ed25519PrivateKey.generate()
        exchange_private = X25519PrivateKey.generate()

        signing_public = (
            signing_private.public_key().public_bytes_raw()
        )

        exchange_public = (
            exchange_private.public_key().public_bytes_raw()
        )

        device_id = sha256(
            signing_public + exchange_public
        ).hexdigest()

        challenge = check(
            post(
                "/team/device-enrollments/challenges",
                {
                    "team_id": team_id,
                    "device_id": device_id,
                    "device_public_keys": {
                        "s": b64url_encode(signing_public),
                        "x": b64url_encode(exchange_public),
                    },
                    "purpose": "enroll",
                },
                member_headers,
            ),
            201,
            "Device enrollment challenge",
        )

        challenge_id = challenge["challenge_id"]

        transcript = build_enrollment_transcript(
            challenge_id,
            team_id,
            device_id,
            challenge["nonce"],
            challenge["server_x25519_public_key"],
        )

        shared_secret = derive_shared_secret_from_encoded_key(
            exchange_private,
            challenge["server_x25519_public_key"],
        )

        proof = {
            "signing_proof": b64url_encode(
                signing_private.sign(transcript)
            ),
            "exchange_proof": b64url_encode(
                compute_exchange_proof(
                    shared_secret,
                    challenge["nonce"],
                    transcript,
                )
            ),
        }

        enrollment = check(
            post(
                f"/team/device-enrollments/{challenge_id}/complete",
                proof,
                member_headers,
            ),
            202,
            "Dual-key enrollment proof",
        )

        assert enrollment["status"] == "pending"

        enrollment_id = enrollment["enrollment_id"]

        # 4. Approve enrollment and issue credential.

        decision_headers = {
            **admin_headers,
            "Idempotency-Key": str(uuid4()),
        }

        decision_payload = {
            "decision": "approved",
            "reason": "Verified E2E device",
        }

        approved = check(
            post(
                f"/admin/device-enrollments/{enrollment_id}/decision",
                decision_payload,
                decision_headers,
            ),
            200,
            "Enrollment approval and credential issuance",
        )

        assert approved["status"] == "approved"

        credential_id = approved["credential_id"]

        repeated = check(
            post(
                f"/admin/device-enrollments/{enrollment_id}/decision",
                decision_payload,
                decision_headers,
            ),
            200,
            "Idempotent enrollment approval",
        )

        assert repeated["credential_id"] == credential_id

        result = check(
            get(
                f"/team/devices/{device_id}/credential",
                member_headers,
            ),
            200,
            "Credential retrieval",
        )

        token = result["credential_jws"]

        # 5. Independently verify the credential signature.

        import json

        header, payload, signature = token.split(".")

        header_data = json.loads(
            b64url_decode(header)
        )

        credential_claims = json.loads(
            b64url_decode(payload)
        )

        assert header_data["alg"] == "Ed25519"

        issuer_public = Ed25519PublicKey.from_public_bytes(
            public_keys[header_data["kid"]]
        )

        issuer_public.verify(
            b64url_decode(signature),
            f"{header}.{payload}".encode("ascii"),
        )

        assert credential_claims["device_id"] == device_id
        assert credential_claims["team_id"] == team_id
        assert credential_claims["credential_id"] == credential_id

        assert township_id in (
            credential_claims["coverage_township_ids"]
        )

        assert (
            credential_claims["not_before_ms"]
            <= current_time_ms()
            < credential_claims["expires_at_ms"]
        )

        print("[PASS] Credential signature and identity verification")

        # 6. Verify signed trust endpoint and caching.

        trust_response = get("/offline/trust")

        trust_result = check(
            trust_response,
            200,
            "Public trust endpoint",
        )

        verify_trust_bundle(
            trust_result["trust_bundle_jws"],
            trusted_root=root,
        )

        etag = trust_response.headers["etag"]

        cached = get(
            "/offline/trust",
            {"If-None-Match": etag},
        )

        assert cached.status_code == 304
        assert cached.content == b""

        print("[PASS] ETag revalidation")

        # 7. Publish revocation and directory snapshots.

        worker = PublicationWorker(
            session_factory=SessionLocal,
            trusted_root=root,
            key_provider=signing_key_provider,
        )

        worker.run_once()
        worker.refresh_once()
        worker.refresh_directory_once()

        check(
            get("/offline/revocations"),
            200,
            "Signed revocation snapshot",
        )

        check(
            get("/offline/team-directory"),
            200,
            "Signed team directory",
        )

        # 8. Revoke the issued credential.

        revocation = post(
            "/admin/revocations",
            {
                "target_type": "credential",
                "target_id": credential_id,
                "reason": "E2E credential revocation",
            },
            {
                **admin_headers,
                "Idempotency-Key": str(uuid4()),
            },
        )

        check(
            revocation,
            200,
            "Credential revocation",
        )

        worker.run_once()
        worker.refresh_directory_once()

        revoked_result = get(
            f"/team/devices/{device_id}/credential",
            member_headers,
        )

        assert revoked_result.status_code in {
            200, 403, 404, 410,
        }

        if revoked_result.status_code == 200:
            assert not revoked_result.json().get(
                "credential_jws"
            )

        print("[PASS] Revoked credential cannot be retrieved")

    print("COMBINED CREDENTIAL LIFECYCLE: PASSED")