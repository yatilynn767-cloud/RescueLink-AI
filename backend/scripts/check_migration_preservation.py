
import argparse
import hashlib
import json
from pathlib import Path

from sqlalchemy import text

from app.core.config import get_settings
from app.db.session import SessionLocal


TABLES = (
    "admin_users",
    "townships",
    "admin_township_scopes",
    "team_applications",
    "application_townships",
    "rescue_teams",
    "team_coverage",
    "team_members",
    "team_verification_reviews",
    "auth_sessions",
    "used_refresh_tokens",
    "audit_logs",
    "idempotency_records",
)

ADMIN_ID = "10000000-0000-4000-8000-000000000001"
APPLICATION_ID = "20000000-0000-4000-8000-000000000001"
TEAM_ID = "30000000-0000-4000-8000-000000000001"

TOWNSHIP_ID = "MIGRATION-TEST-001"

SNAPSHOT_PATH = Path("/tmp/foundation-snapshot.json")


def require_safe_database():
    settings = get_settings()

    if (
        settings.app_env != "testing"
        or settings.database_name != "rescuelink_test"
        or settings.database_host != "db"
    ):
        raise RuntimeError(
            "Migration test requires an isolated Docker test database"
        )


def current_revision(db):
    return db.execute(
        text("SELECT version_num FROM alembic_version")
    ).scalar_one()


def seed(db):
    assert current_revision(db) == "19b02ac58207"

    for table in TABLES:
        count = db.execute(
            text(f"SELECT count(*) FROM {table}")
        ).scalar_one()

        if count != 0:
            raise RuntimeError(
                f"Expected empty test table: {table}"
            )

    db.execute(
        text("""
            INSERT INTO admin_users (
                admin_id,
                email,
                password_hash,
                display_name,
                role
            )
            VALUES (
                :admin_id,
                'migration-test@example.invalid',
                'TEST-ONLY-NON-LOGIN-HASH',
                'Migration Test Administrator',
                'super_admin'
            )
        """),
        {"admin_id": ADMIN_ID},
    )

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
                'Migration Test Township',
                ST_GeomFromText(
                    'POLYGON((0 0, 0 1, 1 1, 1 0, 0 0))'
                ),
                'migration-test-v1',
                'synthetic-test-data'
            )
        """),
        {"township_id": TOWNSHIP_ID},
    )

    db.execute(
        text("""
            INSERT INTO team_applications (
                application_id,
                organization_name,
                contact_person,
                contact_email,
                contact_phone,
                status
            )
            VALUES (
                :application_id,
                'Migration Test Rescue Team',
                'Test Contact',
                'team@example.invalid',
                '000000000',
                'approved'
            )
        """),
        {"application_id": APPLICATION_ID},
    )

    db.execute(
        text("""
            INSERT INTO application_townships (
                application_id,
                township_id
            )
            VALUES (
                :application_id,
                :township_id
            )
        """),
        {
            "application_id": APPLICATION_ID,
            "township_id": TOWNSHIP_ID,
        },
    )

    db.execute(
        text("""
            INSERT INTO rescue_teams (
                team_id,
                application_id,
                organization_name
            )
            VALUES (
                :team_id,
                :application_id,
                'Migration Test Rescue Team'
            )
        """),
        {
            "team_id": TEAM_ID,
            "application_id": APPLICATION_ID,
        },
    )

    db.commit()

    print("FOUNDATION TEST DATA CREATED")


def snapshot(db):
    result = {}

    for table in TABLES:
        rows = db.execute(
            text(
                f"SELECT to_jsonb(t)::text "
                f"FROM {table} AS t "
                f"ORDER BY to_jsonb(t)::text"
            )
        ).scalars().all()

        content = json.dumps(
            rows,
            ensure_ascii=False,
        ).encode("utf-8")

        result[table] = {
            "count": len(rows),
            "sha256": hashlib.sha256(
                content
            ).hexdigest(),
        }

    return result


def verify(db):
    assert current_revision(db) == "f2a6c8d0e4b1"

    expected = json.loads(
        SNAPSHOT_PATH.read_text(
            encoding="utf-8"
        )
    )

    actual = snapshot(db)

    for table in TABLES:
        assert actual[table] == expected[table], (
            f"Data changed during migration: {table}"
        )

        print(
            f"PASS: {table} "
            f"({actual[table]['count']} rows)"
        )

    new_tables = (
        "rescue_devices",
        "device_enrollment_challenges",
        "device_enrollments",
        "issuer_keys",
        "device_credentials",
        "revocations",
        "signed_snapshots",
        "publication_jobs",
        "encrypted_private_keys",
        "sos_incidents",
        "incident_events",
    )

    for table in new_tables:
        exists = db.execute(
            text("SELECT to_regclass(:name)"),
            {"name": f"public.{table}"},
        ).scalar_one()

        assert exists is not None, (
            f"Missing security table: {table}"
        )

        print(f"PASS: new table {table}")

    print("MIGRATION DATA PRESERVATION: PASSED")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["seed", "verify"],
    )

    args = parser.parse_args()

    require_safe_database()

    with SessionLocal() as db:
        if args.action == "seed":
            seed(db)

            SNAPSHOT_PATH.write_text(
                json.dumps(
                    snapshot(db),
                    indent=2,
                ),
                encoding="utf-8",
            )

            print("FOUNDATION SNAPSHOT SAVED")

        else:
            verify(db)


if __name__ == "__main__":
    main()
