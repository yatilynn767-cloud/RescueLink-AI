
from uuid import uuid4

import pytest

from fastapi.testclient import TestClient
from geoalchemy2.elements import WKTElement
from sqlalchemy import delete, select, func

from app.main import app
from app.db.session import SessionLocal
from app.core.security import hash_password

from app.models.administration import (
    AdminUser,
    AdminTownshipScope,
    Township,
    TeamApplication,
    ApplicationTownship,
    TeamVerificationReview,
    RescueTeam,
    TeamCoverage,
    TeamMember,
    AuthSession,
    AuditLog,
    IdempotencyRecord,
)


BASE = "/api/v1"

TEST_PASSWORD = "TestOnlyPassword123!"


@pytest.fixture
def workflow():

    suffix = uuid4().hex

    admin_id = uuid4()
    regional_id = uuid4()

    admin_email = f"admin-{suffix}@example.com"
    regional_email = f"regional-{suffix}@example.com"

    member_email = f"member-{suffix}@example.com"

    township_id = f"TEST-{suffix}"
    organization = f"Test Rescue {suffix}"

    with SessionLocal() as db:

        db.add_all([
            AdminUser(
                admin_id=admin_id,
                email=admin_email,
                password_hash=hash_password(
                    TEST_PASSWORD
                ),
                display_name="Test Super Admin",
                role="super_admin",
                is_active=True,
            ),
            AdminUser(
                admin_id=regional_id,
                email=regional_email,
                password_hash=hash_password(
                    TEST_PASSWORD
                ),
                display_name="Test Regional Admin",
                role="regional_admin",
                is_active=True,
            ),
            Township(
                township_id=township_id,
                name="Temporary Test Township",
                boundary=WKTElement(
                    "POLYGON((0 0,1 0,1 1,0 1,0 0))",
                    srid=-1,
                ),
                dataset_version="test-only",
                source="integration-test",
            ),
        ])

        db.commit()

    try:

        with TestClient(app) as client:

            yield {
                "client": client,
                "admin_id": admin_id,
                "regional_id": regional_id,
                "admin_email": admin_email,
                "regional_email": regional_email,
                "member_email": member_email,
                "township_id": township_id,
                "organization": organization,
            }

    finally:

        with SessionLocal() as db:

            application_ids = list(
                db.scalars(
                    select(
                        TeamApplication.application_id
                    ).where(
                        TeamApplication.organization_name
                        == organization
                    )
                ).all()
            )

            team_ids = list(
                db.scalars(
                    select(RescueTeam.team_id)
                    .where(
                        RescueTeam.application_id.in_(
                            application_ids
                        )
                    )
                ).all()
            )

            member_ids = list(
                db.scalars(
                    select(TeamMember.member_id)
                    .where(
                        TeamMember.team_id.in_(
                            team_ids
                        )
                    )
                ).all()
            )

            admin_ids = [
                admin_id,
                regional_id,
            ]

            db.execute(
                delete(AuthSession).where(
                    AuthSession.member_id.in_(
                        member_ids
                    )
                    | AuthSession.admin_id.in_(
                        admin_ids
                    )
                )
            )

            db.execute(
                delete(AuditLog).where(
                    AuditLog.actor_id.in_(
                        admin_ids + member_ids
                    )
                )
            )

            db.execute(
                delete(IdempotencyRecord).where(
                    IdempotencyRecord.actor_id.in_(
                        admin_ids + member_ids
                    )
                )
            )

            db.execute(
                delete(TeamMember).where(
                    TeamMember.team_id.in_(
                        team_ids
                    )
                )
            )

            db.execute(
                delete(TeamCoverage).where(
                    TeamCoverage.team_id.in_(
                        team_ids
                    )
                )
            )

            db.execute(
                delete(RescueTeam).where(
                    RescueTeam.team_id.in_(
                        team_ids
                    )
                )
            )

            db.execute(
                delete(TeamVerificationReview).where(
                    TeamVerificationReview.application_id.in_(
                        application_ids
                    )
                )
            )

            db.execute(
                delete(ApplicationTownship).where(
                    ApplicationTownship.application_id.in_(
                        application_ids
                    )
                )
            )

            db.execute(
                delete(TeamApplication).where(
                    TeamApplication.application_id.in_(
                        application_ids
                    )
                )
            )

            db.execute(
                delete(AdminTownshipScope).where(
                    AdminTownshipScope.admin_id.in_(
                        admin_ids
                    )
                )
            )

            db.execute(
                delete(AdminUser).where(
                    AdminUser.admin_id.in_(
                        admin_ids
                    )
                )
            )

            db.execute(
                delete(Township).where(
                    Township.township_id
                    == township_id
                )
            )

            db.commit()


def admin_headers(workflow, regional=False):

    email = (
        workflow["regional_email"]
        if regional
        else workflow["admin_email"]
    )

    response = workflow["client"].post(
        f"{BASE}/auth/admin/login",
        json={
            "email": email,
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 200

    token = response.json()["access_token"]

    return {
        "Authorization": f"Bearer {token}"
    }


def application_payload(workflow):

    return {
        "organization_name": workflow["organization"],
        "requested_township_ids": [
            workflow["township_id"]
        ],
        "person_in_charge": {
            "name": "Test Contact",
            "email": "contact@example.com",
            "phone": "09000000000",
        },
    }


def submit_application(workflow):

    response = workflow["client"].post(
        f"{BASE}/team-applications",
        json=application_payload(workflow),
    )

    assert response.status_code == 201

    assert response.json()["status"] == "pending"

    return response.json()["application_id"]


def decision_payload(workflow):

    return {
        "decision": "approved",
        "approved_township_ids": [
            workflow["township_id"]
        ],
        "reason": "Integration test approval",
    }


def approve_application(
    workflow,
    application_id,
    headers,
    key=None,
):

    request_headers = {
        **headers,
        "Idempotency-Key": key or str(uuid4()),
    }

    return workflow["client"].post(
        f"{BASE}/admin/team-applications/"
        f"{application_id}/decision",
        headers=request_headers,
        json=decision_payload(workflow),
    )


def test_application_submission(workflow):

    application_id = submit_application(
        workflow
    )

    assert application_id


def test_unknown_township_rejected(workflow):

    payload = application_payload(workflow)

    payload["requested_township_ids"] = [
        "UNKNOWN-TEST-TOWNSHIP"
    ]

    response = workflow["client"].post(
        f"{BASE}/team-applications",
        json=payload,
    )

    assert response.status_code == 400


def test_duplicate_townships_rejected(workflow):

    payload = application_payload(workflow)

    payload["requested_township_ids"] *= 2

    response = workflow["client"].post(
        f"{BASE}/team-applications",
        json=payload,
    )

    assert response.status_code == 400


def test_application_requires_admin(workflow):

    application_id = submit_application(
        workflow
    )

    response = workflow["client"].get(
        f"{BASE}/admin/team-applications/"
        f"{application_id}"
    )

    assert response.status_code == 401


def test_admin_application_detail(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    response = workflow["client"].get(
        f"{BASE}/admin/team-applications/"
        f"{application_id}",
        headers=headers,
    )

    assert response.status_code == 200

    assert response.json()["status"] == "pending"

    assert response.json()[
        "requested_township_ids"
    ] == [workflow["township_id"]]


def test_regional_admin_without_scope(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(
        workflow,
        regional=True,
    )

    response = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert response.status_code == 403


def test_regional_admin_with_scope(workflow):

    with SessionLocal() as db:

        db.add(
            AdminTownshipScope(
                admin_id=workflow["regional_id"],
                township_id=workflow["township_id"],
                granted_by=workflow["admin_id"],
            )
        )

        db.commit()

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(
        workflow,
        regional=True,
    )

    response = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert response.status_code == 200


def test_application_approval(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    response = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == "approved"
    assert result["team_id"] is not None

    team = workflow["client"].get(
        f"{BASE}/admin/teams/{result['team_id']}",
        headers=headers,
    )

    assert team.status_code == 200

    assert team.json()[
        "coverage_township_ids"
    ] == [workflow["township_id"]]


def test_application_rejection(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    response = workflow["client"].post(
        f"{BASE}/admin/team-applications/"
        f"{application_id}/decision",
        headers={
            **headers,
            "Idempotency-Key": str(uuid4()),
        },
        json={
            "decision": "rejected",
            "approved_township_ids": [],
            "reason": "Integration test rejection",
        },
    )

    assert response.status_code == 200

    assert response.json()["decision"] == "rejected"
    assert response.json()["team_id"] is None


def test_idempotent_approval(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    key = str(uuid4())

    first = approve_application(
        workflow,
        application_id,
        headers,
        key,
    )

    second = approve_application(
        workflow,
        application_id,
        headers,
        key,
    )

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.json() == second.json()

    with SessionLocal() as db:

        count = db.scalar(
            select(func.count())
            .select_from(RescueTeam)
            .where(
                RescueTeam.application_id
                == application_id
            )
        )

        assert count == 1


def test_idempotency_conflict(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    key = str(uuid4())

    first = approve_application(
        workflow,
        application_id,
        headers,
        key,
    )

    assert first.status_code == 200

    payload = decision_payload(workflow)
    payload["reason"] = "Changed request"

    second = workflow["client"].post(
        f"{BASE}/admin/team-applications/"
        f"{application_id}/decision",
        headers={
            **headers,
            "Idempotency-Key": key,
        },
        json=payload,
    )

    assert second.status_code == 409

    assert second.json()["error"]["code"] == (
        "IDEMPOTENCY_CONFLICT"
    )


def test_application_cannot_be_approved_twice(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    first = approve_application(
        workflow,
        application_id,
        headers,
    )

    second = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert first.status_code == 200
    assert second.status_code == 409


def test_complete_member_workflow(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    approval = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert approval.status_code == 200

    team_id = approval.json()["team_id"]

    payload = {
        "email": workflow["member_email"],
        "display_name": "Test Rescue Member",
        "password": TEST_PASSWORD,
        "role": "member",
    }

    created = workflow["client"].post(
        f"{BASE}/admin/teams/{team_id}/members",
        headers=headers,
        json=payload,
    )

    assert created.status_code == 201

    member = created.json()

    assert member["team_id"] == team_id
    assert member["is_active"] is True
    assert "password" not in member
    assert "password_hash" not in member

    duplicate = workflow["client"].post(
        f"{BASE}/admin/teams/{team_id}/members",
        headers=headers,
        json=payload,
    )

    assert duplicate.status_code == 409

    members = workflow["client"].get(
        f"{BASE}/admin/teams/{team_id}/members",
        headers=headers,
    )

    assert members.status_code == 200
    assert members.json()["total"] == 1

    login = workflow["client"].post(
        f"{BASE}/auth/member/login",
        json={
            "email": workflow["member_email"],
            "password": TEST_PASSWORD,
        },
    )

    assert login.status_code == 200

    member_headers = {
        "Authorization": (
            "Bearer "
            + login.json()["access_token"]
        )
    }

    profile = workflow["client"].get(
        f"{BASE}/auth/member/me",
        headers=member_headers,
    )

    assert profile.status_code == 200
    assert profile.json()["team_id"] == team_id

    forbidden = workflow["client"].get(
        f"{BASE}/admin/teams",
        headers=member_headers,
    )

    assert forbidden.status_code == 403


def test_approval_audit_log(workflow):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    approval = approve_application(
        workflow,
        application_id,
        headers,
    )

    assert approval.status_code == 200

    response = workflow["client"].get(
        f"{BASE}/admin/audit-logs",
        headers=headers,
        params={
            "action": "TEAM_APPLICATION_APPROVED",
            "target_id": application_id,
        },
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_regional_admin_cannot_read_global_audit(workflow):

    headers = admin_headers(
        workflow,
        regional=True,
    )

    response = workflow["client"].get(
        f"{BASE}/admin/audit-logs",
        headers=headers,
    )

    assert response.status_code == 403
