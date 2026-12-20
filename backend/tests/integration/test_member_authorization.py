from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.main import app
from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.administration import (
    AdminUser,
    AuthSession,
    AuditLog,
    TeamApplication,
    RescueTeam,
    TeamMember,
)
from app.services.authorization import (
    require_active_team,
    require_team_membership,
    get_approved_township_ids,
    require_admin_scope,
)


client = TestClient(app)

TEST_PASSWORD = "TestPassword123!"


@pytest.fixture
def member_account():

    email = f"member-{uuid4().hex}@example.com"

    with SessionLocal() as db:

        application = TeamApplication(
            organization_name="Test Rescue Organization",
            contact_person="Test Contact",
            contact_email=email,
            contact_phone="test-only",
            status="approved",
        )

        db.add(application)
        db.flush()

        team = RescueTeam(
            application_id=application.application_id,
            organization_name=application.organization_name,
            access_status="active",
        )

        db.add(team)
        db.flush()

        member = TeamMember(
            team_id=team.team_id,
            email=email,
            password_hash=hash_password(TEST_PASSWORD),
            display_name="Test Rescue Member",
            role="member",
            is_active=True,
        )

        db.add(member)
        db.commit()

        account = {
            "application_id": application.application_id,
            "team_id": team.team_id,
            "member_id": member.member_id,
            "email": email,
            "password": TEST_PASSWORD,
        }

    try:
        yield account

    finally:
        with SessionLocal() as db:
            db.execute(
                delete(AuditLog).where(
                    AuditLog.actor_type == "member",
                    AuditLog.actor_id == account["member_id"],
                )
            )


            db.execute(
                delete(AuthSession).where(
                    AuthSession.member_id
                    == account["member_id"]
                )
            )

            db.execute(
                delete(TeamMember).where(
                    TeamMember.member_id
                    == account["member_id"]
                )
            )

            db.execute(
                delete(RescueTeam).where(
                    RescueTeam.team_id
                    == account["team_id"]
                )
            )

            db.execute(
                delete(TeamApplication).where(
                    TeamApplication.application_id
                    == account["application_id"]
                )
            )

            db.commit()


def login(account):

    return client.post(
        "/api/v1/auth/member/login",
        json={
            "email": account["email"],
            "password": account["password"],
        },
    )


def auth_header(token):

    return {
        "Authorization": f"Bearer {token}"
    }


def test_member_login(member_account):

    response = login(member_account)

    assert response.status_code == 200
    assert response.json()["access_token"]
    assert response.json()["refresh_token"]


def test_member_profile(member_account):

    tokens = login(member_account).json()

    response = client.get(
        "/api/v1/auth/member/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 200

    assert response.json()["member_id"] == str(
        member_account["member_id"]
    )

    assert response.json()["team_id"] == str(
        member_account["team_id"]
    )


def test_member_cannot_access_admin(member_account):

    tokens = login(member_account).json()

    response = client.get(
        "/api/v1/auth/admin/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 403


def test_inactive_member_cannot_login(member_account):

    with SessionLocal() as db:

        member = db.get(
            TeamMember,
            member_account["member_id"],
        )

        member.is_active = False
        db.commit()

    assert login(member_account).status_code == 401


def test_suspended_team_cannot_login(member_account):

    with SessionLocal() as db:

        team = db.get(
            RescueTeam,
            member_account["team_id"],
        )

        team.access_status = "suspended"
        db.commit()

    assert login(member_account).status_code == 401


def test_suspended_team_loses_access(member_account):

    tokens = login(member_account).json()

    with SessionLocal() as db:

        team = db.get(
            RescueTeam,
            member_account["team_id"],
        )

        team.access_status = "suspended"
        db.commit()

    response = client.get(
        "/api/v1/auth/member/me",
        headers=auth_header(
            tokens["access_token"]
        ),
    )

    assert response.status_code == 403


def test_suspended_team_cannot_refresh(member_account):

    tokens = login(member_account).json()

    with SessionLocal() as db:

        team = db.get(
            RescueTeam,
            member_account["team_id"],
        )

        team.access_status = "suspended"
        db.commit()

    response = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": tokens["refresh_token"]
        },
    )

    assert response.status_code == 401


def test_active_team_authorization(member_account):

    with SessionLocal() as db:

        require_active_team(
            db,
            member_account["team_id"],
        )


def test_unknown_team_rejected():

    with SessionLocal() as db:

        with pytest.raises(APIError) as error:

            require_active_team(db, uuid4())

        assert error.value.status_code == 403


def test_valid_team_membership(member_account):

    with SessionLocal() as db:

        require_team_membership(
            db,
            member_account["member_id"],
            member_account["team_id"],
        )


def test_wrong_team_membership_rejected(member_account):

    with SessionLocal() as db:

        with pytest.raises(APIError) as error:

            require_team_membership(
                db,
                member_account["member_id"],
                uuid4(),
            )

        assert error.value.status_code == 403


def test_team_without_coverage(member_account):

    with SessionLocal() as db:

        coverage = get_approved_township_ids(
            db,
            member_account["team_id"],
        )

        assert coverage == ()


def test_super_admin_scope():

    with SessionLocal() as db:

        try:

            admin = AdminUser(
                email=f"{uuid4().hex}@example.com",
                password_hash="test-only",
                display_name="Test Super Admin",
                role="super_admin",
            )

            db.add(admin)
            db.flush()

            principal = AdminPrincipal(
                admin_id=admin.admin_id,
                role=admin.role,
            )

            require_admin_scope(
                db,
                principal,
                ["TEST-TOWNSHIP"],
            )

        finally:
            db.rollback()


def test_regional_admin_without_scope_rejected():

    with SessionLocal() as db:

        try:

            admin = AdminUser(
                email=f"{uuid4().hex}@example.com",
                password_hash="test-only",
                display_name="Test Regional Admin",
                role="regional_admin",
            )

            db.add(admin)
            db.flush()

            principal = AdminPrincipal(
                admin_id=admin.admin_id,
                role=admin.role,
            )

            with pytest.raises(APIError) as error:

                require_admin_scope(
                    db,
                    principal,
                    ["TEST-TOWNSHIP"],
                )

            assert error.value.status_code == 403

        finally:
            db.rollback()
