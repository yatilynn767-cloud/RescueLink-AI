
from sqlalchemy.orm import configure_mappers

from app.db.base import Base
import app.models


def test_administration_tables():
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
    }

    assert expected.issubset(Base.metadata.tables)


def test_model_mappers():
    configure_mappers()


def test_foreign_key_targets():
    for table in Base.metadata.tables.values():
        for foreign_key in table.foreign_keys:
            assert foreign_key.column is not None


def test_auth_session_constraint():
    table = Base.metadata.tables["auth_sessions"]

    names = {c.name for c in table.constraints}

    assert "ck_session_exactly_one_account" in names


def test_idempotency_unique_constraint():
    table = Base.metadata.tables["idempotency_records"]

    names = {c.name for c in table.constraints}

    assert "uq_idempotency_actor_operation_key" in names
