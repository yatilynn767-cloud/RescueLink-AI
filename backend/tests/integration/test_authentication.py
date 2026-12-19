from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.main import app
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.administration import (
    AdminUser,
    AuthSession,
    AuditLog,
)


client = TestClient(app)

TEST_PASSWORD = "TestPassword123!"


@pytest.fixture
def admin_account():

    email = f"test-{uuid4().hex}@example.com"

    with SessionLocal() as db:

        admin = AdminUser(
            email=email,
            password_hash=hash_password(TEST_PASSWORD),
            display_name="Integration Test Admin",
            role="super_admin",
            is_active=True,
        )

        db.add(admin)
        db.commit()

        admin_id = admin.admin_id

    try:
        yield {
            "admin_id": admin_id,
            "email": email,
            "password": TEST_PASSWORD,
        }

    finally:
        with SessionLocal() as db:
            db.execute(
                delete(AuditLog).where(
                    AuditLog.actor_type == "admin",
                    AuditLog.actor_id == admin_id,
                )
            )


            db.execute(
                delete(AuthSession).where(
                    AuthSession.admin_id == admin_id
                )
            )

            db.execute(
                delete(AdminUser).where(
                    AdminUser.admin_id == admin_id
                )
            )

            db.commit()


def login(account):

    return client.post(
        "/api/v1/auth/admin/login",
        json={
            "email": account["email"],
            "password": account["password"],
        },
    )


def auth_header(token):

    return {
        "Authorization": f"Bearer {token}"
    }


def test_admin_login(admin_account):

    response = login(admin_account)

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"]
    assert data["refresh_token"]
    assert data["token_type"] == "bearer"


def test_wrong_password(admin_account):

    response = client.post(
        "/api/v1/auth/admin/login",
        json={
            "email": admin_account["email"],
            "password": "WrongPassword123!",
        },
    )

    assert response.status_code == 401


def test_unknown_account():

    response = client.post(
        "/api/v1/auth/admin/login",
        json={
            "email": f"{uuid4().hex}@example.com",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 401


def test_admin_profile(admin_account):

    tokens = login(admin_account).json()

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 200

    assert response.json()["admin_id"] == str(
        admin_account["admin_id"]
    )

    assert response.json()["role"] == "super_admin"


def test_missing_access_token():

    response = client.get(
        "/api/v1/auth/admin/me"
    )

    assert response.status_code == 401


def test_invalid_access_token():

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=auth_header("invalid-token"),
    )

    assert response.status_code == 401


def test_admin_cannot_access_member_profile(
    admin_account,
):

    tokens = login(admin_account).json()

    response = client.get(
        "/api/v1/auth/member/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 403


def test_refresh_token_rotation(admin_account):

    original = login(admin_account).json()

    response = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": original["refresh_token"]
        },
    )

    assert response.status_code == 200

    rotated = response.json()

    assert (
        rotated["refresh_token"]
        != original["refresh_token"]
    )

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=auth_header(
            rotated["access_token"]
        ),
    )

    assert response.status_code == 200


def test_old_refresh_token_rejected(admin_account):

    tokens = login(admin_account).json()

    first = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": tokens["refresh_token"]
        },
    )

    assert first.status_code == 200

    second = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": tokens["refresh_token"]
        },
    )

    assert second.status_code == 401


def test_logout_revokes_access(admin_account):

    tokens = login(admin_account).json()

    headers = auth_header(
        tokens["access_token"]
    )

    response = client.post(
        "/api/v1/auth/logout",
        headers=headers,
    )

    assert response.status_code == 200

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=headers,
    )

    assert response.status_code == 401


def test_logout_revokes_refresh(admin_account):

    tokens = login(admin_account).json()

    response = client.post(
        "/api/v1/auth/logout",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 200

    response = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": tokens["refresh_token"]
        },
    )

    assert response.status_code == 401


def test_inactive_admin_cannot_login(admin_account):

    with SessionLocal() as db:

        admin = db.get(
            AdminUser,
            admin_account["admin_id"],
        )

        admin.is_active = False
        db.commit()

    response = login(admin_account)

    assert response.status_code == 401


def test_deactivated_admin_loses_access(
    admin_account,
):

    tokens = login(admin_account).json()

    with SessionLocal() as db:

        admin = db.get(
            AdminUser,
            admin_account["admin_id"],
        )

        admin.is_active = False
        db.commit()

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 401


def test_refresh_token_stored_as_hash(admin_account):

    tokens = login(admin_account).json()

    with SessionLocal() as db:

        session = db.scalar(
            select(AuthSession).where(
                AuthSession.admin_id
                == admin_account["admin_id"]
            )
        )

        assert session is not None

        assert (
            session.refresh_token_hash
            != tokens["refresh_token"]
        )

        assert len(session.refresh_token_hash) == 64
