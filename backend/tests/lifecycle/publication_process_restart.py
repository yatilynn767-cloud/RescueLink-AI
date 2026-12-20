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


def test_publication_process_restart(monkeypatch):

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


        # 8. Test durable publication failure recovery.

        from datetime import datetime, timezone

        from app.models.publication_jobs import PublicationJob
        from app.services.revocation_snapshot_publication import (
            RevocationSnapshotPublicationService,
        )
        from app.crypto.jws import (
            REVOCATION_TYPE,
            verify_compact_jws,
        )

        payload = {
            "target_type": "credential",
            "target_id": credential_id,
            "reason": "E2E publication recovery test",
        }

        headers = {
            **admin_headers,
            "Idempotency-Key": str(uuid4()),
        }

        def revocation_count(db):
            return db.scalar(
                text("SELECT count(*) FROM revocations")
            )

        def snapshot_version(db):
            return db.scalar(
                select(SignedSnapshot.version)
                .where(
                    SignedSnapshot.snapshot_type == "revocation"
                )
                .order_by(SignedSnapshot.version.desc())
                .limit(1)
            )

        with SessionLocal() as db:
            before_count = revocation_count(db)
            before_version = snapshot_version(db)

            assert before_version is not None

        original_stage = (
            RevocationSnapshotPublicationService.stage_snapshot
        )

        def fail_publication(self, *args, **kwargs):
            # Stage a real signed snapshot inside the savepoint.
            original_stage(self, *args, **kwargs)

            # Simulate a PostgreSQL statement failure.
            self.db.execute(text("SELECT 1 / 0"))

        with monkeypatch.context() as patch:

            patch.setattr(
                RevocationSnapshotPublicationService,
                "stage_snapshot",
                fail_publication,
            )

            failed = post(
                "/admin/revocations",
                payload,
                headers,
            )

            assert failed.status_code == 503
            assert (
                failed.json()["error"]["code"]
                == "PUBLICATION_PENDING"
            )

            assert "_publication_recovery" not in failed.json()

            print("[PASS] Publication failure returns safe HTTP 503")

            # Verify committed data through a new database session.
            with SessionLocal() as db:

                assert revocation_count(db) == before_count + 1

                assert snapshot_version(db) == before_version

                job = db.scalars(
                    select(PublicationJob).where(
                        PublicationJob.snapshot_type == "revocation",
                        PublicationJob.status == "pending",
                    )
                ).one()

                job_id = job.job_id

                assert job.attempt_count == 0
                assert job.snapshot_version is None
                assert job.completed_at is None

            print("[PASS] Revocation committed and failed snapshot rolled back")
            print("[PASS] Durable pending job visible in new session")

            repeated = post(
                "/admin/revocations",
                payload,
                headers,
            )

            assert repeated.status_code == 503
            assert repeated.json() == failed.json()

            with SessionLocal() as db:
                assert revocation_count(db) == before_count + 1

                pending_jobs = db.scalars(
                    select(PublicationJob).where(
                        PublicationJob.snapshot_type == "revocation",
                        PublicationJob.status == "pending",
                    )
                ).all()

                assert len(pending_jobs) == 1
                assert pending_jobs[0].job_id == job_id

            print("[PASS] Pending idempotency prevents duplicate mutation")

            # Retry while the simulated failure remains active.
            retry = worker.run_once()

            assert retry.processed_count == 1
            assert retry.completed_count == 0
            assert retry.pending_count == 1

            with SessionLocal() as db:

                job = db.get(PublicationJob, job_id)

                assert job.status == "pending"
                assert job.attempt_count == 1
                assert job.last_error_code == "PUBLICATION_FAILED"

                assert job.next_attempt_at > datetime.now(
                    timezone.utc
                )

                assert snapshot_version(db) == before_version

            print("[PASS] Failed retry schedules durable backoff")

        # The failure injection is now removed.

        # Advance only the synthetic job schedule.
        # Avoid waiting for the real backoff interval.
        with SessionLocal() as db:

            job = db.get(PublicationJob, job_id)

            job.next_attempt_at = (
                datetime.now(timezone.utc)
                - timedelta(seconds=1)
            )

            db.commit()


        import subprocess
        import sys
        import os

        from types import SimpleNamespace

        from app.crypto.persistent_key_provider import (
            PersistentSigningKeyProvider,
        )

        assert isinstance(
            signing_key_provider,
            PersistentSigningKeyProvider,
        )

        child_code = """
import os
import json

from dataclasses import asdict

from sqlalchemy import text

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.crypto.signing_context import signing_key_provider
from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
)
from app.services.publication_lifecycle import (
    create_publication_worker,
)
from app.services.revocation_snapshot_publication import (
    RevocationSnapshotPublicationService,
)

settings = get_settings()

assert settings.app_env == "testing"
assert settings.database_name == "rescuelink_test"

assert isinstance(
    signing_key_provider,
    PersistentSigningKeyProvider,
)

with SessionLocal() as db:
    assert db.scalar(
        text("SELECT current_database()")
    ) == "rescuelink_test"

worker = create_publication_worker(
    session_factory=SessionLocal,
)

if os.environ["TEST_WORKER_ACTION"] == "crash":

    original_stage = (
        RevocationSnapshotPublicationService.stage_snapshot
    )

    def crash_before_commit(self, *args, **kwargs):

        original_stage(self, *args, **kwargs)

        self.db.flush()

        print("SNAPSHOT_STAGED_BEFORE_CRASH", flush=True)

        os._exit(73)

    RevocationSnapshotPublicationService.stage_snapshot = (
        crash_before_commit
    )

result = worker.run_once()

print(
    "WORKER_RESULT=" + json.dumps({
        "pid": os.getpid(),
        **asdict(result),
    }),
    flush=True,
)
"""

        def run_child(action):

            env = os.environ.copy()

            env["TEST_WORKER_ACTION"] = action

            return subprocess.run(
                [sys.executable, "-c", child_code],
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )

        crashed = run_child("crash")

        assert crashed.returncode == 73, (
            crashed.returncode,
            crashed.stderr[-2000:],
        )

        assert (
            "SNAPSHOT_STAGED_BEFORE_CRASH"
            in crashed.stdout
        )

        print("[PASS] Worker process terminated before commit")

        with SessionLocal() as db:

            job = db.get(PublicationJob, job_id)

            assert job.status == "pending"
            assert job.attempt_count == 1
            assert job.completed_at is None
            assert job.snapshot_version is None

            assert snapshot_version(db) == before_version
            assert revocation_count(db) == before_count + 1

        print("[PASS] Crash preserved durable pending job")
        print("[PASS] Uncommitted snapshot rolled back")

        def read_result(process):

            assert process.returncode == 0, (
                process.returncode,
                process.stderr[-2000:],
            )

            lines = [
                line for line in process.stdout.splitlines()
                if line.startswith("WORKER_RESULT=")
            ]

            assert len(lines) == 1

            result = json.loads(
                lines[0].split("=", 1)[1]
            )

            assert result["pid"] != os.getpid()

            return SimpleNamespace(**result)

        recovered = read_result(
            run_child("recover")
        )

        print("[PASS] Independent process recovered job")

        idle_child = read_result(
            run_child("recover")
        )

        assert idle_child.processed_count == 0
        assert idle_child.completed_count == 0

        print("[PASS] Subsequent process found no duplicate job")

        recovered_worker = PublicationWorker(
            session_factory=SessionLocal,
            trusted_root=root,
            key_provider=signing_key_provider,
        )

        assert recovered.processed_count == 1
        assert recovered.completed_count == 1
        assert recovered.pending_count == 0

        recovered_version = recovered.snapshot_version

        assert recovered_version > before_version

        with SessionLocal() as db:

            job = db.get(PublicationJob, job_id)

            assert job.status == "completed"
            assert job.snapshot_version == recovered_version
            assert job.completed_at is not None
            assert job.last_error_code is None
            assert job.attempt_count == 1

            assert revocation_count(db) == before_count + 1

            snapshot = db.scalars(
                select(SignedSnapshot).where(
                    SignedSnapshot.snapshot_type == "revocation",
                    SignedSnapshot.version == recovered_version,
                )
            ).one()

            verification_key = Ed25519PublicKey.from_public_bytes(
                public_keys[snapshot.signing_kid]
            )

            claims = verify_compact_jws(
                snapshot.signed_jws,
                {
                    snapshot.signing_kid: verification_key,
                },
                expected_type=REVOCATION_TYPE,
            )

            assert claims["version"] == recovered_version

            assert credential_id in claims["revoked_credentials"]

            assert snapshot.content_hash == sha256(
                snapshot.signed_jws.encode("ascii")
            ).hexdigest()

            audit_count = db.scalar(
                text("""
                    SELECT count(*)
                    FROM audit_logs
                    WHERE actor_type = 'system'
                      AND action = 'publication_recovery_completed'
                      AND target_type = 'publication_job'
                      AND target_id = :job_id
                """),
                {"job_id": str(job_id)},
            )

            assert audit_count == 1

        print("[PASS] New worker recovered durable job")
        print("[PASS] Recovered signed snapshot verified")
        print("[PASS] Recovery audit persisted")

        # Same request and same idempotency key now recover HTTP 200.
        successful = post(
            "/admin/revocations",
            payload,
            headers,
        )

        assert successful.status_code == 200

        body = successful.json()

        assert body["snapshot_version"] == recovered_version
        assert "_publication_recovery" not in body

        repeated_success = post(
            "/admin/revocations",
            payload,
            headers,
        )

        assert repeated_success.status_code == 200
        assert repeated_success.json() == body

        print("[PASS] Idempotency recovery HTTP 503 to HTTP 200")

        # Completed jobs must not be processed again.
        idle = recovered_worker.run_once()

        assert idle.processed_count == 0

        with SessionLocal() as db:
            assert revocation_count(db) == before_count + 1
            assert snapshot_version(db) == recovered_version

        print("[PASS] No duplicate revocation or publication")

        check(
            get("/offline/revocations"),
            200,
            "Recovered public revocation endpoint",
        )

        recovered_worker.refresh_directory_once()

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

        print("[PASS] Revoked credential remains unavailable")

    print("PUBLICATION PROCESS RESTART: PASSED")
