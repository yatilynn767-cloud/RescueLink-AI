
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.db.session import engine, SessionLocal
from app.models.administration import (
    AdminUser,
    AuthSession,
    TeamMember,
    IdempotencyRecord,
)


BACKEND_DIR = Path(__file__).resolve().parents[2]


@pytest.fixture
def db():
    session = SessionLocal()

    try:
        yield session
    finally:
        session.rollback()
        session.close()


def test_all_administration_tables_exist():
    expected = {
        "admin_users",
        "townships",
        "admin_township_scopes",
        "team_applications",
        "application_townships",
        "rescue_teams",
        "team_verification_reviews",
        "team_coverage",
        "team_members",
        "auth_sessions",
        "audit_logs",
        "idempotency_records",
        "used_refresh_tokens",
    }

    actual = set(inspect(engine).get_table_names())

    assert expected.issubset(actual)


def test_migration_revision(db):

    config = Config(
        str(BACKEND_DIR / "alembic.ini")
    )

    config.set_main_option(
        "script_location",
        str(BACKEND_DIR / "migrations"),
    )

    script = ScriptDirectory.from_config(config)

    expected_heads = set(script.get_heads())

    actual_heads = set(
        db.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalars().all()
    )

    assert len(expected_heads) == 1
    assert actual_heads == expected_heads


def test_postgis_spatial_index(db):
    definition = db.execute(
        text("""
            SELECT indexdef
            FROM pg_indexes
            WHERE schemaname = current_schema()
              AND tablename = 'townships'
              AND indexname = 'idx_townships_boundary'
        """)
    ).scalar_one()

    assert "USING gist" in definition
    assert "(boundary)" in definition


def test_admin_insert(db):
    admin = AdminUser(
        email=f"{uuid4()}@example.test",
        password_hash="test-only-placeholder",
        display_name="Test Administrator",
        role="super_admin",
    )

    db.add(admin)
    db.flush()

    assert admin.admin_id is not None
    assert admin.is_active is True


def test_invalid_admin_role_rejected(db):
    admin = AdminUser(
        email=f"{uuid4()}@example.test",
        password_hash="test-only-placeholder",
        display_name="Invalid Administrator",
        role="invalid_role",
    )

    db.add(admin)

    with pytest.raises(IntegrityError):
        db.flush()


def test_duplicate_admin_email_rejected(db):
    email = f"{uuid4()}@example.test"

    for _ in range(2):
        db.add(
            AdminUser(
                email=email,
                password_hash="test-only-placeholder",
                display_name="Test Admin",
                role="super_admin",
            )
        )

    with pytest.raises(IntegrityError):
        db.flush()


def test_invalid_foreign_key_rejected(db):
    member = TeamMember(
        team_id=uuid4(),
        email=f"{uuid4()}@example.test",
        password_hash="test-only-placeholder",
        display_name="Test Member",
        role="test_role",
    )

    db.add(member)

    with pytest.raises(IntegrityError):
        db.flush()


def test_session_without_account_rejected(db):
    session = AuthSession(
        refresh_token_hash=uuid4().hex,
        expires_at=datetime.now(timezone.utc)
        + timedelta(hours=1),
    )

    db.add(session)

    with pytest.raises(IntegrityError):
        db.flush()


def test_duplicate_idempotency_key_rejected(db):
    actor_id = uuid4()
    key = uuid4()

    for _ in range(2):
        db.add(
            IdempotencyRecord(
                actor_type="admin",
                actor_id=actor_id,
                operation="test_operation",
                idempotency_key=key,
                request_hash="a" * 64,
                response_status=200,
                response_body={"status": "ok"},
                expires_at=datetime.now(timezone.utc)
                + timedelta(hours=1),
            )
        )

    with pytest.raises(IntegrityError):
        db.flush()
