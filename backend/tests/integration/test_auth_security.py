
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.main import app
from app.core.security import (
    hash_password,
    hash_refresh_token,
)
from app.db.session import SessionLocal
from app.models.administration import (
    AdminUser,
    AuthSession,
    AuditLog,
)
from app.models.authentication import UsedRefreshToken


client = TestClient(app)

TEST_PASSWORD = "SecurityTest123!"


@pytest.fixture
def account():

    email = f"security-{uuid4().hex}@example.com"

    with SessionLocal() as db:

        admin = AdminUser(
            email=email,
            password_hash=hash_password(TEST_PASSWORD),
            display_name="Security Test Admin",
            role="super_admin",
            is_active=True,
        )

        db.add(admin)
        db.commit()

        data = {
            "admin_id": admin.admin_id,
            "email": email,
            "password": TEST_PASSWORD,
        }

    try:
        yield data

    finally:
        with SessionLocal() as db:

            db.execute(
                delete(AuditLog).where(
                    AuditLog.actor_type == "admin",
                    AuditLog.actor_id == data["admin_id"],
                )
            )

            db.execute(
                delete(AuthSession).where(
                    AuthSession.admin_id == data["admin_id"]
                )
            )

            db.execute(
                delete(AdminUser).where(
                    AdminUser.admin_id == data["admin_id"]
                )
            )

            db.commit()


def login(account):

    response = client.post(
        "/api/v1/auth/admin/login",
        json={
            "email": account["email"],
            "password": account["password"],
        },
    )

    assert response.status_code == 200

    return response.json()


def refresh(token):

    return client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": token},
    )


def headers(token):

    return {
        "Authorization": f"Bearer {token}"
    }


def test_refresh_history_stores_hash(account):

    original = login(account)

    response = refresh(
        original["refresh_token"]
    )

    assert response.status_code == 200

    with SessionLocal() as db:

        used = db.scalar(
            select(UsedRefreshToken).where(
                UsedRefreshToken.token_hash
                == hash_refresh_token(
                    original["refresh_token"]
                )
            )
        )

        assert used is not None
        assert len(used.token_hash) == 64

        assert (
            used.token_hash
            != original["refresh_token"]
        )


def test_replay_revokes_entire_session(account):

    original = login(account)

    response = refresh(
        original["refresh_token"]
    )

    assert response.status_code == 200

    rotated = response.json()

    replay = refresh(
        original["refresh_token"]
    )

    assert replay.status_code == 401

    profile = client.get(
        "/api/v1/auth/admin/me",
        headers=headers(
            rotated["access_token"]
        ),
    )

    assert profile.status_code == 401

    assert refresh(
        rotated["refresh_token"]
    ).status_code == 401


def test_replay_does_not_revoke_other_session(account):

    first = login(account)
    second = login(account)

    assert refresh(
        first["refresh_token"]
    ).status_code == 200

    assert refresh(
        first["refresh_token"]
    ).status_code == 401

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=headers(
            second["access_token"]
        ),
    )

    assert response.status_code == 200


def test_authentication_audit_events(account):

    tokens = login(account)

    response = refresh(
        tokens["refresh_token"]
    )

    assert response.status_code == 200

    rotated = response.json()

    response = client.post(
        "/api/v1/auth/logout",
        headers=headers(
            rotated["access_token"]
        ),
    )

    assert response.status_code == 200

    with SessionLocal() as db:

        logs = db.scalars(
            select(AuditLog).where(
                AuditLog.actor_type == "admin",
                AuditLog.actor_id
                == account["admin_id"],
            )
        ).all()

        actions = {log.action for log in logs}

        assert {
            "AUTH_LOGIN",
            "AUTH_REFRESH",
            "AUTH_LOGOUT",
        }.issubset(actions)


def test_replay_creates_audit_event(account):

    tokens = login(account)

    assert refresh(
        tokens["refresh_token"]
    ).status_code == 200

    assert refresh(
        tokens["refresh_token"]
    ).status_code == 401

    with SessionLocal() as db:

        log = db.scalar(
            select(AuditLog).where(
                AuditLog.actor_id
                == account["admin_id"],
                AuditLog.action
                == "AUTH_REFRESH_REPLAY",
            )
        )

        assert log is not None
        assert log.reason is not None


def test_audit_does_not_store_secrets(account):

    tokens = login(account)

    response = refresh(
        tokens["refresh_token"]
    )

    assert response.status_code == 200

    rotated = response.json()

    with SessionLocal() as db:

        logs = db.scalars(
            select(AuditLog).where(
                AuditLog.actor_id
                == account["admin_id"]
            )
        ).all()

        assert logs

        for log in logs:

            content = repr({
                "action": log.action,
                "reason": log.reason,
                "metadata": log.event_metadata,
                "target_id": log.target_id,
            })

            for secret in (
                account["password"],
                tokens["access_token"],
                tokens["refresh_token"],
                rotated["access_token"],
                rotated["refresh_token"],
            ):
                assert secret not in content


def test_expired_session_rejected(account):

    tokens = login(account)

    with SessionLocal() as db:

        session = db.scalar(
            select(AuthSession).where(
                AuthSession.admin_id
                == account["admin_id"]
            )
        )

        now = datetime.now(timezone.utc)

        session.created_at = now - timedelta(days=2)
        session.expires_at = now - timedelta(days=1)

        db.commit()

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=headers(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 401

    assert refresh(
        tokens["refresh_token"]
    ).status_code == 401


def test_concurrent_refresh_requests(account):

    tokens = login(account)

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(
                refresh,
                tokens["refresh_token"],
            )
            for _ in range(2)
        ]

        responses = [
            future.result(timeout=20)
            for future in futures
        ]

    statuses = sorted(
        response.status_code
        for response in responses
    )

    assert statuses == [200, 401]

    successful = next(
        response.json()
        for response in responses
        if response.status_code == 200
    )

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=headers(
            successful["access_token"]
        ),
    )

    assert response.status_code == 401


def test_login_api_rate_limit(account):

    for _ in range(10):

        response = client.post(
            "/api/v1/auth/admin/login",
            json={
                "email": account["email"],
                "password": "WrongPassword123!",
            },
        )

        assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/admin/login",
        json={
            "email": account["email"],
            "password": "WrongPassword123!",
        },
    )

    assert response.status_code == 429

    assert (
        response.json()["error"]["code"]
        == "RATE_LIMITED"
    )
