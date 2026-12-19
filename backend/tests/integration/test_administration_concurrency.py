
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select, func

from app.main import app
from app.db.session import SessionLocal

from app.models.administration import (
    RescueTeam,
    TeamVerificationReview,
    TeamCoverage,
    AuditLog,
    IdempotencyRecord,
    AdminTownshipScope,
)

from test_administration_workflow import (
    workflow,
    admin_headers,
    submit_application,
    decision_payload,
    BASE,
)


def concurrent_decisions(
    application_id,
    payload,
    requests,
):

    barrier = Barrier(len(requests))

    def send_request(request_headers):

        with TestClient(app) as client:

            barrier.wait(timeout=15)

            response = client.post(
                f"{BASE}/admin/team-applications/"
                f"{application_id}/decision",
                headers=request_headers,
                json=payload,
            )

            return (
                response.status_code,
                response.json(),
            )

    with ThreadPoolExecutor(
        max_workers=len(requests)
    ) as executor:

        return list(
            executor.map(
                send_request,
                requests,
            )
        )


def assert_single_approval(
    application_id,
):

    with SessionLocal() as db:

        teams = db.scalars(
            select(RescueTeam)
            .where(
                RescueTeam.application_id
                == application_id
            )
        ).all()

        assert len(teams) == 1

        team = teams[0]

        review_count = db.scalar(
            select(func.count())
            .select_from(TeamVerificationReview)
            .where(
                TeamVerificationReview.application_id
                == application_id
            )
        )

        assert review_count == 1

        coverage_count = db.scalar(
            select(func.count())
            .select_from(TeamCoverage)
            .where(
                TeamCoverage.team_id
                == team.team_id
            )
        )

        assert coverage_count == 1

        audit_count = db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.target_type
                == "team_application",
                AuditLog.target_id
                == application_id,
                AuditLog.action
                == "TEAM_APPLICATION_APPROVED",
            )
        )

        assert audit_count == 1


def test_concurrent_approval_different_admins(
    workflow,
):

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

    first_headers = admin_headers(
        workflow
    )

    second_headers = admin_headers(
        workflow,
        regional=True,
    )

    results = concurrent_decisions(
        application_id,
        decision_payload(workflow),
        [
            {
                **first_headers,
                "Idempotency-Key": str(uuid4()),
            },
            {
                **second_headers,
                "Idempotency-Key": str(uuid4()),
            },
        ],
    )

    statuses = sorted(
        status for status, body in results
    )

    assert statuses == [200, 409]

    assert_single_approval(
        application_id
    )


def test_concurrent_identical_idempotency_key(
    workflow,
):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    key = str(uuid4())

    request_headers = {
        **headers,
        "Idempotency-Key": key,
    }

    results = concurrent_decisions(
        application_id,
        decision_payload(workflow),
        [
            request_headers.copy(),
            request_headers.copy(),
        ],
    )

    assert results[0][0] == 200
    assert results[1][0] == 200

    assert results[0][1] == results[1][1]

    assert_single_approval(
        application_id
    )

    with SessionLocal() as db:

        count = db.scalar(
            select(func.count())
            .select_from(IdempotencyRecord)
            .where(
                IdempotencyRecord.actor_type
                == "admin",
                IdempotencyRecord.actor_id
                == workflow["admin_id"],
                IdempotencyRecord.operation
                == "team_application_decision",
            )
        )

        assert count == 1


def test_concurrent_different_idempotency_keys(
    workflow,
):

    application_id = submit_application(
        workflow
    )

    headers = admin_headers(workflow)

    results = concurrent_decisions(
        application_id,
        decision_payload(workflow),
        [
            {
                **headers,
                "Idempotency-Key": str(uuid4()),
            },
            {
                **headers,
                "Idempotency-Key": str(uuid4()),
            },
        ],
    )

    statuses = sorted(
        status for status, body in results
    )

    assert statuses == [200, 409]

    assert_single_approval(
        application_id
    )
