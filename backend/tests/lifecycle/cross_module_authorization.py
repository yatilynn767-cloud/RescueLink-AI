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


def test_cross_module_authorization(monkeypatch):

    import os

    assert os.environ.get("RESCUELINK_DOCKER_TEST") == "1"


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


    from pathlib import Path
    import json

    from app.services.gis_import import import_candidate_dataset

    gis_path = Path("/gis-candidate")

    with SessionLocal() as db:
        imported = import_candidate_dataset(
            db,
            manifest=json.loads(
                (gis_path / "manifest.json").read_text(
                    encoding="utf-8-sig"
                )
            ),
            geojson_raw=(
                gis_path / "YGN_TOWNSHIP.geojson"
            ).read_bytes(),
            index_raw=(
                gis_path / "township_index_ygn_v1.json"
            ).read_bytes(),
        )

        assert imported.inserted == 45
        assert imported.skipped == 0

    dataset_version = imported.dataset_version

    with SessionLocal() as db:
        locations = db.execute(
            text("""
                SELECT township_id,
                       ST_Y(ST_PointOnSurface(boundary)) AS latitude,
                       ST_X(ST_PointOnSurface(boundary)) AS longitude
                FROM townships
                WHERE dataset_version = :version
                ORDER BY township_id
                LIMIT 2
            """),
            {"version": dataset_version},
        ).mappings().all()

        assert len(locations) == 2

        township_id = locations[0]["township_id"]
        latitude = locations[0]["latitude"]
        longitude = locations[0]["longitude"]

    print("[GIS PASS] Imported 45 candidate townships")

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


        def create_team(member_email):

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


            return (
                team_id,
                device_id,
                credential_id,
                token,
                member_headers,
                enrollment_id,
                decision_headers,
                decision_payload,
                challenge_id,
                proof,
                member_login,
            )

        first = create_team(
            f"first-{suffix}@example.com"
        )

        second = create_team(
            f"second-{suffix}@example.com"
        )

        assert first[0] != second[0]
        assert first[1] != second[1]
        assert first[2] != second[2]

        print("[GIS PASS] Two independently enrolled rescue teams")


        from datetime import datetime, timezone
        from app.services.rescue_matching import (
            RescueMatchingService,
            MatchingStatus,
        )

        def match(lat=latitude, lon=longitude):

            with SessionLocal() as db:

                return RescueMatchingService(
                    db,
                    root,
                ).match(
                    latitude=lat,
                    longitude=lon,
                    dataset_version=dataset_version,
                    required_assistance="help",
                )

        def candidate_ids(result):
            return [
                item.team_id
                for item in result.candidates
            ]


        # Cross-module authorization security tests.

        def snapshot():
            tables = (
                "rescue_teams",
                "team_members",
                "team_coverage",
                "rescue_devices",
                "device_enrollment_challenges",
                "device_enrollments",
                "device_credentials",
                "issuer_keys",
                "revocations",
                "signed_snapshots",
                "publication_jobs",
                "idempotency_records",
            )

            result = {}

            with SessionLocal() as db:
                assert db.scalar(
                    text("SELECT current_database()")
                ) == "rescuelink_test"

                for table in tables:
                    rows = db.scalars(
                        text(
                            f"SELECT to_jsonb(t)::text "
                            f"FROM {table} AS t "
                            f"ORDER BY to_jsonb(t)::text"
                        )
                    ).all()

                    digest = sha256()

                    for row in rows:
                        digest.update(row.encode("utf-8"))
                        digest.update(b"\\n")

                    result[table] = (
                        len(rows),
                        digest.hexdigest(),
                    )

            return result

        def denied(response, expected, stage):
            assert response.status_code in expected, (
                f"{stage}: HTTP {response.status_code}"
            )
            assert not response.json().get("credential_jws")
            print(f"[SECURITY PASS] {stage}")

        first_headers = first[4]
        second_headers = second[4]

        first_credential_path = (
            f"/team/devices/{first[1]}/credential"
        )

        second_credential_path = (
            f"/team/devices/{second[1]}/credential"
        )

        first_enrollment_path = (
            f"/team/device-enrollments/{first[5]}"
        )

        decision_path = (
            f"/admin/device-enrollments/{first[5]}/decision"
        )

        access_path = f"/admin/teams/{first[0]}/access"

        baseline = snapshot()

        # 1. Unauthenticated credential access.

        denied(
            get(first_credential_path),
            {401},
            "Unauthenticated credential access rejected",
        )

        # 2. Cross-team credential access.

        denied(
            get(first_credential_path, second_headers),
            {404},
            "Team B cannot retrieve Team A credential",
        )

        denied(
            get(second_credential_path, first_headers),
            {404},
            "Team A cannot retrieve Team B credential",
        )

        # 3. Cross-team enrollment status.

        denied(
            get(first_enrollment_path, second_headers),
            {404},
            "Cross-team enrollment status rejected",
        )

        # 4. Cross-team consumed challenge replay.

        denied(
            post(
                f"/team/device-enrollments/{first[8]}/complete",
                first[9],
                second_headers,
            ),
            {400, 403, 404},
            "Cross-team challenge replay rejected",
        )

        # 5. Member cannot perform admin approval.

        denied(
            post(
                decision_path,
                first[7],
                {
                    **second_headers,
                    "Idempotency-Key": first[6]["Idempotency-Key"],
                },
            ),
            {401, 403},
            "Member cannot replay administrator approval",
        )

        # 6. Member cannot suspend another team.

        denied(
            post(
                access_path,
                {
                    "action": "suspend",
                    "reason": "Unauthorized security test",
                },
                {
                    **second_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            {401, 403},
            "Member cannot suspend rescue team",
        )

        assert snapshot() == baseline

        print(
            "[SECURITY PASS] Unauthorized requests "
            "did not mutate protected database records"
        )

        # 7. Both teams eligible before suspension.

        assert set(candidate_ids(match())) == {
            first[0],
            second[0],
        }

        # 8. Authorized team suspension.

        suspend_payload = {
            "action": "suspend",
            "reason": "Cross-module security validation",
        }

        suspend_headers = {
            **admin_headers,
            "Idempotency-Key": str(uuid4()),
        }

        suspended = check(
            post(
                access_path,
                suspend_payload,
                suspend_headers,
            ),
            200,
            "Authorized team suspension",
        )

        assert suspended["access_status"] == "suspended"
        assert suspended["revoked_credential_count"] == 1

        # 9. Existing access token rejected.

        denied(
            get("/auth/member/me", first_headers),
            {401, 403},
            "Suspended team access token rejected",
        )

        # 10. New login rejected.

        denied(
            post(
                "/auth/member/login",
                {
                    "email": f"first-{suffix}@example.com",
                    "password": password,
                },
            ),
            {401},
            "Suspended team login rejected",
        )

        # 11. Refresh token rejected.

        denied(
            post(
                "/auth/refresh",
                {"refresh_token": first[10]["refresh_token"]},
            ),
            {401},
            "Suspended team refresh rejected",
        )

        # 12. Suspended team credential access rejected.

        denied(
            get(first_credential_path, first_headers),
            {401, 403},
            "Suspended team credential access rejected",
        )

        # 13. Suspended team excluded from matching.

        assert candidate_ids(match()) == [second[0]]

        print(
            "[SECURITY PASS] Suspended team excluded from matching"
        )

        # 14. Approval replay rejected during suspension.

        denied(
            post(
                decision_path,
                first[7],
                first[6],
            ),
            {403},
            "Approval replay blocked after suspension",
        )

        # 15. Authorized reinstatement.

        reinstated = check(
            post(
                access_path,
                {
                    "action": "reinstate",
                    "reason": "Cross-module security validation",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            200,
            "Authorized team reinstatement",
        )

        assert reinstated["access_status"] == "active"

        # 16. Login works after reinstatement.

        new_login = check(
            post(
                "/auth/member/login",
                {
                    "email": f"first-{suffix}@example.com",
                    "password": password,
                },
            ),
            200,
            "Reinstated team login",
        )

        new_headers = {
            "Authorization": (
                f"Bearer {new_login['access_token']}"
            ),
        }

        # 17. Revoked credential remains revoked.

        denied(
            get(first_credential_path, new_headers),
            {403},
            "Old credential remains revoked after reinstatement",
        )

        # 18. Old approval cannot bypass revocation.

        denied(
            post(
                decision_path,
                first[7],
                first[6],
            ),
            {403},
            "Idempotent approval cannot bypass revocation",
        )

        # 19. Reinstatement alone cannot restore matching.

        assert candidate_ids(match()) == [second[0]]

        print(
            "[SECURITY PASS] Reinstated team without "
            "valid credential remains excluded"
        )

        # 20. Unaffected team retains valid credential.

        unaffected = check(
            get(second_credential_path, second_headers),
            200,
            "Unaffected team credential retrieval",
        )

        assert unaffected["credential_jws"] == second[3]

        print(
            "[SECURITY PASS] Other rescue team remains operational"
        )

        print("STEP 46BC CROSS-MODULE SECURITY PASSED")
