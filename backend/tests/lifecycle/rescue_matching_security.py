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


def test_rescue_matching_security(monkeypatch):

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


            return team_id, device_id, credential_id, token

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

        # 1. Both independently enrolled teams are eligible.

        result = match()

        assert result.status == MatchingStatus.MATCHED
        assert result.township_id == township_id

        assert set(candidate_ids(result)) == {
            first[0], second[0],
        }

        expected_devices = {
            first[0]: first[1],
            second[0]: second[1],
        }

        for candidate in result.candidates:
            assert candidate.device_ids == (
                expected_devices[candidate.team_id],
            )

        print("[GIS PASS] Both signed credentials matched")

        # 2. Equal availability must use deterministic ordering.

        with SessionLocal.begin() as db:

            db.execute(
                text("""
                    UPDATE rescue_teams
                    SET availability = 'unknown',
                        availability_reported_at = :now
                    WHERE team_id IN (:first, :second)
                """),
                {
                    "now": datetime.now(timezone.utc),
                    "first": first[0],
                    "second": second[0],
                },
            )

        assert candidate_ids(match()) == sorted([
            first[0], second[0],
        ])

        print("[GIS PASS] Deterministic team ID ranking")

        # 3. Available team must rank before unknown team.

        preferred = max(first[0], second[0])

        with SessionLocal.begin() as db:

            db.execute(
                text("""
                    UPDATE rescue_teams
                    SET availability = 'available',
                        availability_reported_at = :now
                    WHERE team_id = :team_id
                """),
                {
                    "now": datetime.now(timezone.utc),
                    "team_id": preferred,
                },
            )

        ranked = match()

        assert ranked.candidates[0].team_id == preferred
        assert ranked.candidates[0].availability == "available"

        print("[GIS PASS] Available team ranked first")

        # 4. Another township must not match these teams.

        outside = match(
            lat=locations[1]["latitude"],
            lon=locations[1]["longitude"],
        )

        assert outside.township_id == locations[1]["township_id"]
        assert outside.status == MatchingStatus.PENDING
        assert outside.pending_reason == "no_eligible_team"
        assert outside.candidates == ()

        print("[GIS PASS] Unauthorized township excluded")


        # Verify genuine signed credential at its expiry boundary.

        from uuid import UUID

        from app.models.credentials import DeviceCredential
        from app.crypto.jws import (
            CREDENTIAL_TYPE,
            verify_compact_jws,
        )
        from app.services.directory_credentials import (
            DirectoryCredentialService,
        )

        with SessionLocal() as db:

            credential = db.get(
                DeviceCredential,
                UUID(str(first[2])),
            )

            assert credential is not None
            assert credential.credential_jws == first[3]

            issuer = db.get(
                IssuerKey,
                credential.issuer_kid,
            )

            assert issuer is not None

            verified_claims = verify_compact_jws(
                credential.credential_jws,
                {
                    issuer.kid:
                        Ed25519PublicKey.from_public_bytes(
                            issuer.public_key
                        )
                },
                expected_type=CREDENTIAL_TYPE,
            )

            assert verified_claims == credential.claims

            service = RescueMatchingService(db, root)

            devices = service.devices.get_active_devices(
                team_id=UUID(str(first[0])),
            )

            device = next(
                item for item in devices
                if item.device_id == first[1]
            )

            team = {
                "team_id": str(first[0]),
                "organization_name":
                    verified_claims["organization_name"],
                "coverage_township_ids":
                    verified_claims["coverage_township_ids"],
            }

            verifier = DirectoryCredentialService(db, root)

            before_expiry = (
                credential.expires_at
                - timedelta(milliseconds=1)
            )

            trust_claims = verifier.load_verified_trust_bundle(
                now=before_expiry,
            )

            def verify_at(now):

                return verifier.verify_device_credential(
                    device=device,
                    credential=credential,
                    team=team,
                    trust_claims=trust_claims,
                    now=now,
                )

            assert verify_at(before_expiry) is True

            assert verify_at(
                credential.expires_at
            ) is False

            assert verify_at(
                credential.expires_at
                + timedelta(milliseconds=1)
            ) is False

            assert credential.credential_jws == first[3]

        print("[SECURITY PASS] Genuine signed credential verified")
        print("[SECURITY PASS] Valid immediately before expiry")
        print("[SECURITY PASS] Rejected at exact expiry")
        print("[SECURITY PASS] Rejected after expiry")
        print("[SECURITY PASS] Original signed credential unchanged")



        # Deterministic concurrent device revocation test.

        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        verification_finished = Event()
        resume_matching = Event()

        def matching_during_revocation():

            with SessionLocal() as db:

                service = RescueMatchingService(db, root)

                original_verify = (
                    service.credentials.verify_device_credential
                )

                def paused_verify(**kwargs):

                    valid = original_verify(**kwargs)

                    if (
                        valid
                        and kwargs["device"].device_id == first[1]
                    ):

                        verification_finished.set()

                        if not resume_matching.wait(timeout=30):
                            raise TimeoutError(
                                "Revocation synchronization timed out"
                            )

                    return valid

                service.credentials.verify_device_credential = (
                    paused_verify
                )

                return service.match(
                    latitude=latitude,
                    longitude=longitude,
                    dataset_version=dataset_version,
                    required_assistance="help",
                )

        with ThreadPoolExecutor(max_workers=1) as executor:

            future = executor.submit(
                matching_during_revocation
            )

            try:

                assert verification_finished.wait(
                    timeout=30
                ), "Matching verification did not reach barrier"

                check(
                    post(
                        "/admin/revocations",
                        {
                            "target_type": "device",
                            "target_id": first[1],
                            "reason":
                                "Concurrent matching revocation test",
                        },
                        {
                            **admin_headers,
                            "Idempotency-Key": str(uuid4()),
                        },
                    ),
                    200,
                    "Concurrent device revocation",
                )

            finally:

                resume_matching.set()

            concurrent_result = future.result(timeout=30)

        concurrent_devices = {
            device_id
            for candidate in concurrent_result.candidates
            for device_id in candidate.device_ids
        }

        if first[1] in concurrent_devices:

            print(
                "[RACE OBSERVED] In-flight result contains "
                "a device revoked after credential verification"
            )

        else:

            print(
                "[RACE OBSERVED] In-flight result excluded "
                "the revoked device"
            )

        # Fresh matching must exclude the revoked device.

        fresh = match()

        assert candidate_ids(fresh) == [second[0]]

        assert all(
            first[1] not in candidate.device_ids
            for candidate in fresh.candidates
        )

        print("[SECURITY PASS] Fresh matching excludes revoked device")

        print(
            "[SECURITY NOTE] Assignment-time security "
            "revalidation is mandatory"
        )

        # 6. Actual credential issuer revocation API.

        issuer_header = json.loads(
            b64url_decode(second[3].split(".")[0])
        )

        check(
            post(
                "/admin/revocations",
                {
                    "target_type": "issuer_key",
                    "target_id": issuer_header["kid"],
                    "reason": "GIS lifecycle issuer revocation",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            200,
            "Actual issuer revocation",
        )

        final = match()

        assert final.status == MatchingStatus.PENDING
        assert final.pending_reason == "no_eligible_team"
        assert final.candidates == ()

        print("[GIS PASS] Revoked issuer excluded")

    print("FINAL MATCHING SECURITY VALIDATION: PASSED")
