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


def test_sos_matching_integration(monkeypatch):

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


        import runpy
        import pytest

        from app.services.spatial_resolution import (
            SpatialResolutionError,
        )

        helpers = runpy.run_path(
            str(
                Path(__file__).resolve().parents[1]
                / "unit"
                / "test_sos_intake_security.py"
            )
        )

        make_event = helpers["make_event"]
        sign_event = helpers["sign_event"]

        incident_cache = {}

        def read_incident(sos_id):

            with SessionLocal() as db:

                assert db.scalar(
                    text("SELECT current_database()")
                ) == "rescuelink_test"

                incident = db.execute(
                    text("""
                        SELECT
                            sos_id,
                            origin_device_id,
                            assignment_status,
                            rescue_status,
                            reported_township_id,
                            boundary_dataset_version,
                            ST_Y(location) AS latitude,
                            ST_X(location) AS longitude,
                            ST_SRID(location) AS srid,
                            to_jsonb(sos_incidents)::text
                                AS complete_record
                        FROM sos_incidents
                        WHERE sos_id = :sos_id
                    """),
                    {"sos_id": sos_id},
                ).mappings().one()

                events = db.execute(
                    text("""
                        SELECT
                            event_jws,
                            event_hash,
                            to_jsonb(incident_events)::text
                                AS complete_record
                        FROM incident_events
                        WHERE sos_id = :sos_id
                        ORDER BY event_id
                    """),
                    {"sos_id": sos_id},
                ).mappings().all()

                assert len(events) == 1

                return dict(incident), dict(events[0])

        def create_incident(lat, lon):

            with_location = lat is not None

            assert with_location == (lon is not None)

            key, payload = make_event(with_location)

            data = payload["data"]

            if with_location:

                data["location"]["latitude"] = lat
                data["location"]["longitude"] = lon

                # Intentionally report a different township.
                # The server-side resolver must not trust it.

                data["township_id"] = (
                    locations[1]["township_id"]
                    if lat == latitude and lon == longitude
                    else township_id
                )

                data["township_source"] = "gps"

                data["boundary_dataset_version"] = (
                    "untrusted-client-version"
                )

            else:

                data["location"] = None

                data.pop("township_id", None)
                data.pop("township_source", None)
                data.pop("boundary_dataset_version", None)

            token = sign_event(key, payload)

            body = check(
                post(
                    "/sos/incidents",
                    {"event_jws": token},
                ),
                201,
                "Signed SOS submitted",
            )

            sos_id = body["sos_id"]

            assert sos_id == payload["sos_id"]

            assert body["delivery_status"] == "server_stored"
            assert body["assignment_status"] == "unassigned"
            assert body["rescue_status"] == "unconfirmed"

            incident, event = read_incident(sos_id)

            assert incident["origin_device_id"] == (
                payload["actor_device_id"]
            )

            assert event["event_jws"] == token

            assert event["event_hash"] == sha256(
                token.encode("ascii")
            ).hexdigest()

            if with_location:

                assert incident["latitude"] == pytest.approx(lat)
                assert incident["longitude"] == pytest.approx(lon)
                assert incident["srid"] == 4326

                assert incident["reported_township_id"] == (
                    data["township_id"]
                )

                assert incident["boundary_dataset_version"] == (
                    "untrusted-client-version"
                )

            else:

                assert incident["latitude"] is None
                assert incident["longitude"] is None

            before_retry = read_incident(sos_id)

            retry = check(
                post(
                    "/sos/incidents",
                    {"event_jws": token},
                ),
                200,
                "Duplicate SOS submission",
            )

            assert retry["result"] == "already_stored"

            assert retry["received_at_ms"] == (
                body["received_at_ms"]
            )

            assert read_incident(sos_id) == before_retry

            print(
                "[CROSS-MODULE PASS] "
                "Signed event and duplicate storage verified"
            )

            return sos_id

        def match_stored_incident(
            sos_id,
            version=dataset_version,
        ):

            before = read_incident(sos_id)

            incident, event = before

            try:

                with SessionLocal() as db:

                    result = RescueMatchingService(
                        db,
                        root,
                    ).match(
                        latitude=incident["latitude"],
                        longitude=incident["longitude"],
                        dataset_version=version,
                        required_assistance="help",
                    )

                return result

            finally:

                after = read_incident(sos_id)

                assert after == before

                assert after[0]["assignment_status"] == (
                    "unassigned"
                )

                assert after[0]["rescue_status"] == (
                    "unconfirmed"
                )

        def match(lat=latitude, lon=longitude):

            cache_key = (lat, lon)

            if cache_key not in incident_cache:

                incident_cache[cache_key] = (
                    create_incident(lat, lon)
                )

            return match_stored_incident(
                incident_cache[cache_key]
            )

        # Reject an event signed by the wrong citizen key.

        _, invalid_payload = make_event(True)
        wrong_key, _ = make_event(True)

        invalid_token = sign_event(
            wrong_key,
            invalid_payload,
        )

        check(
            post(
                "/sos/incidents",
                {"event_jws": invalid_token},
            ),
            400,
            "Invalid citizen signature rejected",
        )

        with SessionLocal() as db:

            for table in (
                "sos_incidents",
                "incident_events",
            ):

                count = db.scalar(
                    text(
                        f"SELECT COUNT(*) FROM {table} "
                        "WHERE sos_id = :sos_id"
                    ),
                    {"sos_id": invalid_payload["sos_id"]},
                )

                assert count == 0

        print(
            "[CROSS-MODULE PASS] "
            "Invalid signature created no database records"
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


        # Verify matching uses stored coordinates, not client claims.

        primary_sos_id = incident_cache[
            (latitude, longitude)
        ]

        stored, _ = read_incident(primary_sos_id)

        assert stored["reported_township_id"] != township_id

        resolved = match_stored_incident(primary_sos_id)

        assert resolved.township_id == township_id

        assert resolved.dataset_version == dataset_version

        print(
            "[CROSS-MODULE PASS] "
            "Untrusted client township and version ignored"
        )

        # Missing GPS must preserve the incident as pending.

        missing = match(lat=None, lon=None)

        assert missing.status == MatchingStatus.PENDING

        assert missing.pending_reason == (
            "location_unavailable"
        )

        assert missing.candidates == ()

        print(
            "[CROSS-MODULE PASS] "
            "Stored SOS without GPS remains pending"
        )

        # An invalid server-selected dataset must fail closed.

        with pytest.raises(SpatialResolutionError):

            match_stored_incident(
                primary_sos_id,
                version="nonexistent-server-dataset",
            )

        print(
            "[CROSS-MODULE PASS] "
            "Unknown server dataset rejected"
        )

        # Snapshot all existing SOS and signed event records.

        def incident_snapshot():

            with SessionLocal() as db:

                result = {}

                for table in (
                    "sos_incidents",
                    "incident_events",
                ):

                    rows = db.execute(
                        text(
                            f"SELECT to_jsonb(t)::text "
                            f"FROM {table} AS t "
                            "ORDER BY to_jsonb(t)::text"
                        )
                    ).scalars().all()

                    result[table] = (
                        len(rows),
                        sha256(
                            "\\n".join(rows).encode("utf-8")
                        ).hexdigest(),
                    )

                return result

        before_revocations = incident_snapshot()

        assert before_revocations["sos_incidents"][0] == 3

        assert before_revocations["incident_events"][0] == 3


        # 5. Actual device revocation API.

        check(
            post(
                "/admin/revocations",
                {
                    "target_type": "device",
                    "target_id": first[1],
                    "reason": "GIS lifecycle device revocation",
                },
                {
                    **admin_headers,
                    "Idempotency-Key": str(uuid4()),
                },
            ),
            200,
            "Actual device revocation",
        )

        assert candidate_ids(match()) == [second[0]]

        print("[GIS PASS] Revoked device excluded")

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

        assert incident_snapshot() == before_revocations

        for sos_id in incident_cache.values():

            incident, event = read_incident(sos_id)

            assert incident["assignment_status"] == "unassigned"
            assert incident["rescue_status"] == "unconfirmed"

            assert event["event_hash"] == sha256(
                event["event_jws"].encode("ascii")
            ).hexdigest()

        print(
            "[CROSS-MODULE PASS] "
            "All original incident and signed event records preserved"
        )

        print(
            "[CROSS-MODULE PASS] "
            "Matching never created an authoritative assignment"
        )


    print("SOS TO SECURE MATCHING INTEGRATION: PASSED")
