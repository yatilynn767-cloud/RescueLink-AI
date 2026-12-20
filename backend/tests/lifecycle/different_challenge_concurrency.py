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


def test_different_challenge_concurrency(monkeypatch):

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
            RescueDevice,
        )

        from app.models.credentials import DeviceCredential
        from app.models.encrypted_keys import EncryptedPrivateKey

        from app.crypto.persistent_key_provider import (
            PersistentSigningKeyProvider,
            PersistentEphemeralKeyProvider,
        )

        from app.crypto.key_provider import KeyNotFoundError

        from app.api.v1.device_enrollments import key_provider

        from app.services.enrollment_database import (
            EnrollmentDatabaseService,
        )

        assert isinstance(
            signing_key_provider,
            PersistentSigningKeyProvider,
        )

        assert isinstance(
            key_provider,
            PersistentEphemeralKeyProvider,
        )

        print("[PASS] Persistent providers are active")

        challenge_uuid = UUID(challenge_id)

        complete_path = (
            f"/team/device-enrollments/{challenge_id}/complete"
        )

        device_payload = {
            "team_id": team_id,
            "device_id": device_id,
            "device_public_keys": {
                "s": b64url_encode(signing_public),
                "x": b64url_encode(exchange_public),
            },
            "purpose": "enroll",
        }

        with SessionLocal() as db:
            row = db.get(
                DeviceEnrollmentChallenge,
                challenge_uuid,
            )

            assert row is not None

            member_id = row.member_id
            team_uuid = row.team_id
            reference = row.ephemeral_key_reference

            assert reference is not None

            assert db.get(
                EncryptedPrivateKey,
                reference,
            ) is not None

        class InjectedCommitFailure(RuntimeError):
            pass

        def fail_outer_commit(session):
            if not session.in_nested_transaction():
                session.flush()

                raise InjectedCommitFailure(
                    "Injected pre-commit failure"
                )

        def count_rows(model, condition=None):
            with SessionLocal() as db:
                statement = (
                    select(func.count())
                    .select_from(model)
                )

                if condition is not None:
                    statement = statement.where(condition)

                return db.scalar(statement)

        def assert_unconsumed():
            with SessionLocal() as db:
                row = db.get(
                    DeviceEnrollmentChallenge,
                    challenge_uuid,
                )

                assert row.consumed_at is None
                assert row.proof_hash is None

                assert (
                    row.ephemeral_key_reference
                    == reference
                )

                assert db.get(
                    EncryptedPrivateKey,
                    reference,
                ) is not None

            assert count_rows(
                DeviceEnrollment,
                DeviceEnrollment.challenge_id
                == challenge_uuid,
            ) == 0

        # 1. Challenge creation atomicity.

        challenge_count_before = count_rows(
            DeviceEnrollmentChallenge
        )

        key_count_before = count_rows(
            EncryptedPrivateKey
        )

        with SessionLocal() as db:
            service = EnrollmentDatabaseService(
                db,
                key_provider,
            )

            event.listen(
                db,
                "before_commit",
                fail_outer_commit,
            )

            try:
                service.create_challenge(
                    authenticated_member_id=member_id,
                    authorized_team_id=team_uuid,
                    payload=device_payload,
                )

            except InjectedCommitFailure:
                pass

            else:
                raise AssertionError(
                    "Expected injected commit failure"
                )

            assert not db.in_transaction()

        assert count_rows(
            DeviceEnrollmentChallenge
        ) == challenge_count_before

        assert count_rows(
            EncryptedPrivateKey
        ) == key_count_before

        print("[PASS] Challenge creation rollback")

        # 2. Challenge completion atomicity.

        with SessionLocal() as db:
            service = EnrollmentDatabaseService(
                db,
                key_provider,
            )

            event.listen(
                db,
                "before_commit",
                fail_outer_commit,
            )

            try:
                service.complete_challenge(
                    challenge_id=challenge_uuid,
                    authenticated_member_id=member_id,
                    authorized_team_id=team_uuid,
                    payload=proof,
                )

            except InjectedCommitFailure:
                pass

            else:
                raise AssertionError(
                    "Expected injected commit failure"
                )

            assert not db.in_transaction()

        assert_unconsumed()

        assert key_provider.get(reference) is not None

        print("[PASS] Completion rollback preserved challenge and key")

        # 3. Real HTTP response for corrupted stored key.

        with SessionLocal.begin() as db:
            key_row = db.get(
                EncryptedPrivateKey,
                reference,
            )

            original_ciphertext = bytes(
                key_row.ciphertext
            )

            key_row.ciphertext = bytes(
                [original_ciphertext[0] ^ 1]
            ) + original_ciphertext[1:]

        try:
            response = post(
                complete_path,
                proof,
                member_headers,
            )

            assert response.status_code == 500

            assert (
                response.json()["error"]["code"]
                == "INTERNAL_ERROR"
            )

            assert_unconsumed()

        finally:
            with SessionLocal.begin() as db:
                key_row = db.get(
                    EncryptedPrivateKey,
                    reference,
                )

                key_row.ciphertext = original_ciphertext

        assert key_provider.get(reference) is not None

        print("[PASS] Corrupted key returns HTTP 500 without consumption")

        # 4. Concurrent completion of the same challenge.

        def parallel_posts(path, requests):
            barrier = Barrier(len(requests))

            def send(request):
                payload, headers = request

                barrier.wait(timeout=20)

                return post(
                    path,
                    payload,
                    headers,
                )

            with ThreadPoolExecutor(
                max_workers=len(requests)
            ) as executor:

                futures = [
                    executor.submit(send, request)
                    for request in requests
                ]

                return [
                    future.result(timeout=60)
                    for future in futures
                ]

        responses = parallel_posts(
            complete_path,
            [
                (proof, member_headers)
                for _ in range(4)
            ],
        )

        for response in responses:
            assert response.status_code == 202, (
                response.status_code,
                response.text[:300],
            )

        results = [
            response.json()
            for response in responses
        ]

        assert all(
            result == results[0]
            for result in results
        )

        enrollment_id = results[0]["enrollment_id"]

        assert results[0]["status"] == "pending"

        assert count_rows(
            DeviceEnrollment,
            DeviceEnrollment.challenge_id
            == challenge_uuid,
        ) == 1

        with SessionLocal() as db:
            row = db.get(
                DeviceEnrollmentChallenge,
                challenge_uuid,
            )

            assert row.consumed_at is not None
            assert row.proof_hash is not None
            assert row.ephemeral_key_reference is None

            assert db.get(
                EncryptedPrivateKey,
                reference,
            ) is None

        try:
            key_provider.get(reference)

        except KeyNotFoundError:
            pass

        else:
            raise AssertionError(
                "Consumed ephemeral key still available"
            )

        print("[PASS] Four concurrent completions produced one enrollment")

        # 5. Modified proof replay.

        raw = bytearray(
            b64url_decode(proof["signing_proof"])
        )

        raw[0] ^= 1

        modified_proof = {
            **proof,
            "signing_proof": b64url_encode(bytes(raw)),
        }

        response = post(
            complete_path,
            modified_proof,
            member_headers,
        )

        assert response.status_code == 409

        assert (
            response.json()["error"]["code"]
            == "IDEMPOTENCY_CONFLICT"
        )

        print("[PASS] Modified proof replay rejected")


        # Create another challenge for the same device.

        second_challenge = check(
            post(
                "/team/device-enrollments/challenges",
                device_payload,
                member_headers,
            ),
            201,
            "Second device challenge",
        )

        second_id = second_challenge["challenge_id"]

        assert second_id != challenge_id

        second_transcript = build_enrollment_transcript(
            second_id,
            team_id,
            device_id,
            second_challenge["nonce"],
            second_challenge["server_x25519_public_key"],
        )

        second_secret = derive_shared_secret_from_encoded_key(
            exchange_private,
            second_challenge["server_x25519_public_key"],
        )

        second_proof = {
            "signing_proof": b64url_encode(
                signing_private.sign(second_transcript)
            ),
            "exchange_proof": b64url_encode(
                compute_exchange_proof(
                    second_secret,
                    second_challenge["nonce"],
                    second_transcript,
                )
            ),
        }

        second_result = check(
            post(
                f"/team/device-enrollments/{second_id}/complete",
                second_proof,
                member_headers,
            ),
            202,
            "Second enrollment completion",
        )

        second_enrollment_id = second_result["enrollment_id"]

        assert second_enrollment_id != enrollment_id
        assert second_result["status"] == "pending"

        assert count_rows(
            DeviceEnrollment,
            DeviceEnrollment.device_id == device_id,
        ) == 2

        print("[PASS] Two distinct verified enrollments")

        barrier = Barrier(2)

        def approve(target_id):
            barrier.wait(timeout=20)

            return post(
                f"/admin/device-enrollments/{target_id}/decision",
                {
                    "decision": "approved",
                    "reason": "Concurrent distinct enrollment approval",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(approve, target_id)
                for target_id in (
                    enrollment_id,
                    second_enrollment_id,
                )
            ]

            responses = [
                future.result(timeout=60)
                for future in futures
            ]

        assert sorted(
            response.status_code
            for response in responses
        ) == [200, 409], [
            (response.status_code, response.text[:300])
            for response in responses
        ]

        for response in responses:
            if response.status_code == 409:
                assert (
                    response.json()["error"]["code"]
                    == "INVALID_TRANSITION"
                )

        assert count_rows(
            RescueDevice,
            RescueDevice.device_id == device_id,
        ) == 1

        assert count_rows(
            DeviceCredential,
            DeviceCredential.device_id == device_id,
        ) == 1

        with SessionLocal() as db:
            first = db.get(
                DeviceEnrollment,
                UUID(enrollment_id),
            )

            second = db.get(
                DeviceEnrollment,
                UUID(second_enrollment_id),
            )

            assert sorted(
                [first.status, second.status]
            ) == ["approved", "pending"]

        print("[PASS] One device and one credential")

        print("[PASS] Losing approval preserved pending enrollment")

    print("DIFFERENT CHALLENGE CONCURRENCY PASSED")
