from __future__ import annotations

import hashlib
import os

from pathlib import Path

import pytest

from sqlalchemy import text

from app.db.session import SessionLocal

from app.services.gis_import import (
    EXPECTED_COUNT,
    import_candidate_dataset,
    parse_json,
)


pytestmark = pytest.mark.skipif(
    os.environ.get("RESCUELINK_DOCKER_TEST") != "1"
    or os.environ.get("APP_ENV") != "testing"
    or os.environ.get("DATABASE_NAME") != "rescuelink_test",
    reason="Requires isolated GIS test database",
)


DATASET_DIR = Path("/gis-candidate")


PROTECTED_TABLES = (
    "admin_users",
    "admin_township_scopes",
    "team_applications",
    "application_townships",
    "rescue_teams",
    "team_coverage",
    "team_members",
    "team_verification_reviews",
    "auth_sessions",
    "used_refresh_tokens",
    "rescue_devices",
    "device_enrollment_challenges",
    "device_enrollments",
    "device_credentials",
    "issuer_keys",
    "revocations",
    "signed_snapshots",
    "publication_jobs",
    "encrypted_private_keys",
    "audit_logs",
    "idempotency_records",
    "sos_incidents",
    "incident_events",
)


def verify_database():

    with SessionLocal() as db:

        actual = db.execute(
            text("SELECT current_database()")
        ).scalar_one()

        assert actual == "rescuelink_test"


def snapshot():

    result = {}

    with SessionLocal() as db:

        for table in PROTECTED_TABLES:

            rows = db.execute(text(f"""
                SELECT to_jsonb(t)::text
                FROM {table} AS t
                ORDER BY to_jsonb(t)::text
            """)).scalars().all()

            digest = hashlib.sha256()

            for row in rows:

                digest.update(
                    row.encode("utf-8")
                )

                digest.update(b"\n")

            result[table] = {
                "count": len(rows),
                "sha256": digest.hexdigest(),
            }

    return result


def township_snapshot():

    with SessionLocal() as db:

        rows = db.execute(text("""
            SELECT
                township_id,
                name,
                dataset_version,
                source,
                updated_at,
                ST_AsEWKB(boundary) AS geometry
            FROM townships
            ORDER BY township_id
        """)).all()

        return {
            row.township_id: row
            for row in rows
        }


def load_candidate():

    return {
        "manifest": parse_json(
            (DATASET_DIR / "manifest.json").read_bytes()
        ),
        "geojson_raw": (
            DATASET_DIR / "YGN_TOWNSHIP.geojson"
        ).read_bytes(),
        "index_raw": (
            DATASET_DIR / "township_index_ygn_v1.json"
        ).read_bytes(),
    }


def test_populated_database_preservation():

    verify_database()

    before = snapshot()

    for table in (
        "rescue_teams",
        "team_coverage",
        "team_members",
        "rescue_devices",
        "device_credentials",
    ):

        assert before[table]["count"] > 0, (
            f"Required populated table is empty: {table}"
        )

    townships_before = township_snapshot()

    assert townships_before

    dataset = load_candidate()

    with SessionLocal() as db:

        result = import_candidate_dataset(
            db,
            **dataset,
        )

    assert result.total == EXPECTED_COUNT
    assert result.inserted == EXPECTED_COUNT
    assert result.skipped == 0

    after = snapshot()

    assert after == before

    townships_after = township_snapshot()

    assert len(townships_after) == (
        len(townships_before) + EXPECTED_COUNT
    )

    for township_id, row in townships_before.items():

        assert townships_after[township_id] == row

    print("\n=== PROTECTED TABLE PRESERVATION ===")

    for table, state in after.items():

        print(
            table,
            "records:",
            state["count"],
            "UNCHANGED",
        )

    print(
        "Existing townships preserved:",
        len(townships_before),
    )

    print("New GIS records:", result.inserted)

    with SessionLocal() as db:

        retry = import_candidate_dataset(
            db,
            **dataset,
        )

    assert retry.inserted == 0
    assert retry.skipped == EXPECTED_COUNT

    assert snapshot() == before

    assert township_snapshot() == townships_after

    print("Duplicate import preservation: PASS")
    print("GIS SECURITY DATA PRESERVATION: PASS")
