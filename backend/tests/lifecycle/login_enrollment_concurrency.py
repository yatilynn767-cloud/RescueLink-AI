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


def test_login_enrollment_concurrency(monkeypatch):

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



        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from uuid import UUID

        from sqlalchemy import func, event
        from app.models.device_security import (
            DeviceEnrollmentChallenge,
            DeviceEnrollment,
        )

        with SessionLocal() as db:
            assert db.scalar(
                text("SELECT current_database()")
            ) == "rescuelink_test"

            challenge_uuid = UUID(challenge_id)

            challenge_row = db.get(
                DeviceEnrollmentChallenge,
                challenge_uuid,
            )

            assert challenge_row is not None

        complete_path = (
            f"/team/device-enrollments/{challenge_id}/complete"
        )

        login_payload = {
            "email": member_email,
            "password": password,
        }

        def parallel_operations(operations):
            barrier = Barrier(len(operations))

            def execute(operation):
                path, payload, headers = operation
                barrier.wait(timeout=20)
                return post(path, payload, headers)

            with ThreadPoolExecutor(
                max_workers=len(operations)
            ) as executor:
                futures = [
                    executor.submit(execute, operation)
                    for operation in operations
                ]

                return [
                    future.result(timeout=60)
                    for future in futures
                ]

        # Bound database waits in this test process.

        with SessionLocal() as db:
            engine = db.get_bind()

        def configure_timeout(
            conn, cursor, statement,
            parameters, context, executemany
        ):
            if "FOR UPDATE" in statement.upper():
                cursor.execute(
                    "SET LOCAL lock_timeout = '10s'"
                )

        event.listen(
            engine,
            "before_cursor_execute",
            configure_timeout,
        )

        try:
            for round_number in range(1, 5):
                operations = [
                    (
                        "/auth/member/login",
                        login_payload,
                        None,
                    ),
                    (
                        complete_path,
                        proof,
                        member_headers,
                    ),
                ]

                responses = parallel_operations(operations)

                assert responses[0].status_code == 200, (
                    round_number,
                    responses[0].status_code,
                )

                assert responses[1].status_code == 202, (
                    round_number,
                    responses[1].status_code,
                )

                result = responses[1].json()

                if round_number == 1:
                    original_result = result
                else:
                    assert result == original_result

                print(
                    f"[PASS] Concurrent login and enrollment "
                    f"round {round_number}"
                )

            with SessionLocal() as db:
                count = db.scalar(
                    select(func.count())
                    .select_from(DeviceEnrollment)
                    .where(
                        DeviceEnrollment.challenge_id
                        == challenge_uuid
                    )
                )

                assert count == 1

                row = db.get(
                    DeviceEnrollmentChallenge,
                    challenge_uuid,
                )

                assert row.consumed_at is not None
                assert row.proof_hash is not None

            print("[PASS] Exactly one enrollment persisted")

            raw = bytearray(
                b64url_decode(proof["signing_proof"])
            )

            raw[0] ^= 1

            modified_proof = {
                **proof,
                "signing_proof": b64url_encode(bytes(raw)),
            }

            rejected = post(
                complete_path,
                modified_proof,
                member_headers,
            )

            assert rejected.status_code == 409

            assert (
                rejected.json()["error"]["code"]
                == "IDEMPOTENCY_CONFLICT"
            )

            print("[PASS] Modified proof replay rejected")

            check(
                post(
                    "/auth/member/login",
                    login_payload,
                ),
                200,
                "Authentication remains operational",
            )

        finally:
            event.remove(
                engine,
                "before_cursor_execute",
                configure_timeout,
            )

    print("LOGIN ENROLLMENT CONCURRENCY PASSED")
