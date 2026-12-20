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


def test_extended_credential_lifecycle(monkeypatch):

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

        # 8. Extended lifecycle and security checks.

        from datetime import datetime, timezone
        from uuid import UUID

        from sqlalchemy import func

        from app.models.credentials import DeviceCredential
        from app.models.device_security import (
            RescueDevice,
            DeviceEnrollment,
            DeviceEnrollmentChallenge,
        )
        from app.services.credential_retrieval import (
            CredentialRetrievalService,
        )
        from app.services.enrollment_database import (
            EnrollmentDatabaseService,
        )
        import app.services.credential_retrieval as retrieval_module

        challenge_path = "/team/device-enrollments/challenges"
        credential_path = f"/team/devices/{device_id}/credential"

        device_payload = {
            "team_id": team_id,
            "device_id": device_id,
            "device_public_keys": {
                "s": b64url_encode(signing_public),
                "x": b64url_encode(exchange_public),
            },
            "purpose": "renew",
        }

        def reject(response, status, code, stage):
            assert response.status_code == status, (
                f"{stage}: {response.status_code} "
                f"{response.text[:300]}"
            )

            body = response.json()

            assert body["error"]["code"] == code
            assert not body.get("credential_jws")

            print(f"[PASS] {stage}")

        def make_proof(challenge_data):
            message = build_enrollment_transcript(
                challenge_data["challenge_id"],
                team_id,
                device_id,
                challenge_data["nonce"],
                challenge_data["server_x25519_public_key"],
            )

            secret = derive_shared_secret_from_encoded_key(
                exchange_private,
                challenge_data["server_x25519_public_key"],
            )

            return {
                "signing_proof": b64url_encode(
                    signing_private.sign(message)
                ),
                "exchange_proof": b64url_encode(
                    compute_exchange_proof(
                        secret,
                        challenge_data["nonce"],
                        message,
                    )
                ),
            }

        def modify_proof(value):
            raw = bytearray(b64url_decode(value))
            raw[0] ^= 1
            return b64url_encode(bytes(raw))

        def credential_count():
            with SessionLocal() as db:
                return db.scalar(
                    select(func.count())
                    .select_from(DeviceCredential)
                    .where(DeviceCredential.device_id == device_id)
                )

        assert credential_count() == 1

        # 9. Duplicate enrollment prevention.

        reject(
            post(
                challenge_path,
                {**device_payload, "purpose": "enroll"},
                member_headers,
            ),
            403,
            "FORBIDDEN",
            "Duplicate device enrollment rejected",
        )

        # 10. Unknown device cannot renew.

        unknown_s = Ed25519PrivateKey.generate()
        unknown_x = X25519PrivateKey.generate()

        unknown_s_raw = unknown_s.public_key().public_bytes_raw()
        unknown_x_raw = unknown_x.public_key().public_bytes_raw()

        unknown_id = sha256(
            unknown_s_raw + unknown_x_raw
        ).hexdigest()

        reject(
            post(
                challenge_path,
                {
                    **device_payload,
                    "device_id": unknown_id,
                    "device_public_keys": {
                        "s": b64url_encode(unknown_s_raw),
                        "x": b64url_encode(unknown_x_raw),
                    },
                },
                member_headers,
            ),
            403,
            "FORBIDDEN",
            "Unknown device renewal rejected",
        )

        # 11. Authentication and team authorization.

        assert get(credential_path).status_code == 401
        print("[PASS] Unauthenticated credential retrieval rejected")

        reject(
            post(
                challenge_path,
                {
                    **device_payload,
                    "team_id": str(uuid4()),
                },
                member_headers,
            ),
            403,
            "FORBIDDEN",
            "Unauthorized team challenge rejected",
        )

        reject(
            get(
                f"/team/devices/{unknown_id}/credential",
                member_headers,
            ),
            404,
            "NOT_FOUND",
            "Unknown device credential retrieval rejected",
        )

        # 12. Expired challenge without waiting five minutes.

        expired_challenge = check(
            post(
                challenge_path,
                device_payload,
                member_headers,
            ),
            201,
            "Create challenge for expiration test",
        )

        expired_proof = make_proof(expired_challenge)

        future = datetime.fromtimestamp(
            expired_challenge["expires_at_ms"] / 1000,
            tz=timezone.utc,
        ) + timedelta(seconds=1)

        with monkeypatch.context() as patch:
            patch.setattr(
                EnrollmentDatabaseService,
                "_now",
                staticmethod(lambda: future),
            )

            reject(
                post(
                    f"/team/device-enrollments/"
                    f"{expired_challenge['challenge_id']}/complete",
                    expired_proof,
                    member_headers,
                ),
                410,
                "CHALLENGE_EXPIRED",
                "Expired challenge rejected",
            )

        # 13. Valid renewal challenge.

        renewal = check(
            post(
                challenge_path,
                device_payload,
                member_headers,
            ),
            201,
            "Credential renewal challenge",
        )

        renewal_challenge_id = renewal["challenge_id"]

        complete_path = (
            f"/team/device-enrollments/"
            f"{renewal_challenge_id}/complete"
        )

        renewal_proof = make_proof(renewal)

        invalid_signature = {
            **renewal_proof,
            "signing_proof": modify_proof(
                renewal_proof["signing_proof"]
            ),
        }

        invalid_exchange = {
            **renewal_proof,
            "exchange_proof": modify_proof(
                renewal_proof["exchange_proof"]
            ),
        }

        reject(
            post(
                complete_path,
                invalid_signature,
                member_headers,
            ),
            400,
            "INVALID_REQUEST",
            "Invalid Ed25519 proof rejected",
        )

        reject(
            post(
                complete_path,
                invalid_exchange,
                member_headers,
            ),
            400,
            "INVALID_REQUEST",
            "Invalid X25519 exchange proof rejected",
        )

        with SessionLocal() as db:
            row = db.get(
                DeviceEnrollmentChallenge,
                UUID(renewal_challenge_id),
            )

            assert row.consumed_at is None

        print("[PASS] Invalid proofs did not consume challenge")

        # 14. Complete renewal and verify replay behavior.

        pending = check(
            post(
                complete_path,
                renewal_proof,
                member_headers,
            ),
            202,
            "Valid renewal proof accepted",
        )

        assert pending["status"] == "pending"
        assert pending["credential_jws"] is None

        renewal_id = pending["enrollment_id"]

        replay = check(
            post(
                complete_path,
                renewal_proof,
                member_headers,
            ),
            202,
            "Identical proof retry",
        )

        assert replay == pending

        reject(
            post(
                complete_path,
                invalid_signature,
                member_headers,
            ),
            409,
            "IDEMPOTENCY_CONFLICT",
            "Modified consumed proof rejected",
        )

        with SessionLocal() as db:
            count = db.scalar(
                select(func.count())
                .select_from(DeviceEnrollment)
                .where(
                    DeviceEnrollment.challenge_id
                    == UUID(renewal_challenge_id)
                )
            )

            assert count == 1

        print("[PASS] No duplicate enrollment record")

        # 15. Approve renewal.

        renewal_headers = {
            **admin_headers,
            "Idempotency-Key": str(uuid4()),
        }

        renewal_payload = {
            "decision": "approved",
            "reason": "Extended lifecycle renewal test",
        }

        renewal_decision_path = (
            f"/admin/device-enrollments/{renewal_id}/decision"
        )

        renewed = check(
            post(
                renewal_decision_path,
                renewal_payload,
                renewal_headers,
            ),
            200,
            "Credential renewal approved",
        )

        renewed_id = renewed["credential_id"]

        assert renewed["status"] == "approved"
        assert renewed_id != credential_id
        assert credential_count() == 2

        repeated_renewal = check(
            post(
                renewal_decision_path,
                renewal_payload,
                renewal_headers,
            ),
            200,
            "Idempotent renewal approval",
        )

        assert repeated_renewal == renewed
        assert credential_count() == 2

        reject(
            post(
                renewal_decision_path,
                {
                    **renewal_payload,
                    "reason": "Different request with same key",
                },
                renewal_headers,
            ),
            409,
            "IDEMPOTENCY_CONFLICT",
            "Changed idempotent request rejected",
        )

        # 16. Verify latest credential.

        latest = check(
            get(credential_path, member_headers),
            200,
            "Renewed credential retrieval",
        )

        latest_token = latest["credential_jws"]

        assert latest_token != token

        h, p, s = latest_token.split(".")

        latest_header = json.loads(b64url_decode(h))
        latest_claims = json.loads(b64url_decode(p))

        assert latest_header["alg"] == "Ed25519"

        Ed25519PublicKey.from_public_bytes(
            public_keys[latest_header["kid"]]
        ).verify(
            b64url_decode(s),
            f"{h}.{p}".encode("ascii"),
        )

        assert latest_claims["credential_id"] == renewed_id
        assert latest_claims["device_id"] == device_id
        assert latest_claims["team_id"] == team_id

        assert (
            latest_claims["device_public_keys"]
            == credential_claims["device_public_keys"]
        )

        assert (
            latest_claims["coverage_township_ids"]
            == credential_claims["coverage_township_ids"]
        )

        assert (
            latest_claims["not_before_ms"]
            <= current_time_ms()
            < latest_claims["expires_at_ms"]
        )

        print("[PASS] Renewed signature and identity verified")

        old_status = check(
            get(
                f"/team/device-enrollments/{enrollment_id}",
                member_headers,
            ),
            200,
            "Previous enrollment status",
        )

        assert old_status["credential_jws"] is None

        # 17. Credential expiration boundary.
        # Freeze only the retrieval service clock.

        expiry = datetime.fromtimestamp(
            latest_claims["expires_at_ms"] / 1000,
            tz=timezone.utc,
        )

        class ExpiredClock(datetime):
            @classmethod
            def now(cls, tz=None):
                if tz is None:
                    return expiry.replace(tzinfo=None)
                return expiry.astimezone(tz)

        with monkeypatch.context() as patch:
            patch.setattr(
                retrieval_module,
                "datetime",
                ExpiredClock,
            )

            expired_result = check(
                get(credential_path, member_headers),
                200,
                "Expired credential retrieval",
            )

            assert expired_result == {
                "status": "expired",
                "credential_jws": None,
            }

        restored = check(
            get(credential_path, member_headers),
            200,
            "Credential retrieval after clock restoration",
        )

        assert restored["credential_jws"] == latest_token

        # 18. Revoke the entire device.

        check(
            post(
                "/admin/revocations",
                {
                    "target_type": "device",
                    "target_id": device_id,
                    "reason": "Extended lifecycle device revocation",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            200,
            "Device revocation",
        )

        reject(
            get(credential_path, member_headers),
            403,
            "DEVICE_REVOKED",
            "Revoked device credential retrieval rejected",
        )

        for purpose in ("enroll", "renew"):
            reject(
                post(
                    challenge_path,
                    {**device_payload, "purpose": purpose},
                    member_headers,
                ),
                403,
                "FORBIDDEN",
                f"Revoked device {purpose} rejected",
            )

        with SessionLocal() as db:
            device = db.get(RescueDevice, device_id)
            assert device.device_status == "revoked"

        assert credential_count() == 2

        print("[PASS] Device revocation persisted")
        print("[PASS] No additional credentials issued")

    print("EXTENDED CREDENTIAL LIFECYCLE: PASSED")
