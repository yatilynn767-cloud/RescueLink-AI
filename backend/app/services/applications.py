from app.services.list_queries import page, scoped_statement, load_scoped_coverage
from app.models.administration import TeamApplication, ApplicationTownship
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError

from app.models.administration import (
    AdminUser,
    TeamVerificationReview,
)

from app.repositories.applications import (
    create_application,
    get_application,
    get_requested_township_ids,
)

from app.repositories.teams import (
    create_team,
    create_team_coverage,
)

from app.schemas.applications import (
    TeamApplicationRequest,
    TeamApplicationResponse,
    ApplicationDetailResponse,
    ApplicationListResponse,
    ApplicationDecisionRequest,
    ApplicationDecisionResponse,
    PersonInCharge,
)

from app.services.townships import (
    validate_township_ids,
    validate_approved_coverage,
)

from app.services.authorization import (
    require_admin_scope,
)

from app.services.audit import record_audit

from app.services.idempotency import (
    calculate_request_hash,
    check_idempotency,
    save_idempotency_result,
)


DECISION_OPERATION = "team_application_decision"


def submit_application(
    db: Session,
    request: TeamApplicationRequest,
) -> TeamApplicationResponse:

    township_ids = validate_township_ids(
        db,
        request.requested_township_ids,
    )

    application = create_application(
        db,
        organization_name=request.organization_name,
        contact_person=request.person_in_charge.name,
        contact_email=str(
            request.person_in_charge.email
        ).lower(),
        contact_phone=request.person_in_charge.phone,
        township_ids=township_ids,
    )

    response = TeamApplicationResponse(
        application_id=application.application_id,
        status="pending",
    )

    db.commit()

    return response


def lock_active_admin(
    db: Session,
    admin: AdminPrincipal,
) -> AdminPrincipal:

    account = db.scalar(
        select(AdminUser)
        .where(
            AdminUser.admin_id == admin.admin_id
        )
        .with_for_update()
        .execution_options(
            populate_existing=True
        )
    )

    if (
        account is None
        or not account.is_active
        or account.role not in {
            "super_admin",
            "regional_admin",
        }
    ):
        raise APIError(
            "FORBIDDEN",
            "Admin access denied",
            403,
        )

    return AdminPrincipal(
        admin_id=account.admin_id,
        role=account.role,
    )


def build_application_detail(
    db: Session,
    application_id: UUID,
) -> ApplicationDetailResponse:

    application = get_application(
        db,
        application_id,
    )

    if application is None:
        raise APIError(
            "NOT_FOUND",
            "Application not found",
            404,
        )

    township_ids = get_requested_township_ids(
        db,
        application_id,
    )

    return application_response(application, township_ids)


def application_response(application, township_ids):
    return ApplicationDetailResponse(
        application_id=application.application_id,
        organization_name=application.organization_name,
        person_in_charge=PersonInCharge(
            name=application.contact_person,
            email=application.contact_email,
            phone=application.contact_phone,
        ),
        requested_township_ids=list(
            township_ids
        ),
        status=application.status,
        submitted_at=application.submitted_at,
        updated_at=application.updated_at,
    )


def get_admin_application(
    db: Session,
    admin: AdminPrincipal,
    application_id: UUID,
) -> ApplicationDetailResponse:

    application = get_application(
        db,
        application_id,
    )

    if application is None:
        raise APIError(
            "NOT_FOUND",
            "Application not found",
            404,
        )

    township_ids = get_requested_township_ids(
        db,
        application_id,
    )

    require_admin_scope(
        db,
        admin,
        township_ids,
    )

    return build_application_detail(
        db,
        application_id,
    )


def get_admin_applications(db: Session, admin: AdminPrincipal, status: str | None = None, *, search: str | None = None, township_id: str | None = None, limit: int | None = None, offset: int = 0) -> ApplicationListResponse:
    statement = scoped_statement(select(TeamApplication), admin, ApplicationTownship, ApplicationTownship.application_id, TeamApplication.application_id)
    if status is not None:
        statement = statement.where(TeamApplication.status == status)
    if search is not None:
        statement = statement.where(TeamApplication.organization_name.icontains(search, autoescape=True))
    if township_id is not None:
        statement = statement.where(select(1).select_from(ApplicationTownship).where(ApplicationTownship.application_id == TeamApplication.application_id, ApplicationTownship.township_id == township_id).exists())
    rows, total = page(db, statement, (TeamApplication.submitted_at.desc(), TeamApplication.application_id), limit, offset)
    records = load_scoped_coverage(db, admin, rows, TeamApplication, ApplicationTownship, TeamApplication.application_id, ApplicationTownship.application_id)
    return ApplicationListResponse(items=[application_response(row, coverage) for row, coverage in records], total=total)


def decide_application(
    db: Session,
    admin: AdminPrincipal,
    application_id: UUID,
    request: ApplicationDecisionRequest,
    idempotency_key: UUID,
) -> ApplicationDecisionResponse:

    admin = lock_active_admin(
        db,
        admin,
    )

    application = get_application(
        db,
        application_id,
        for_update=True,
    )

    if application is None:
        raise APIError(
            "NOT_FOUND",
            "Application not found",
            404,
        )

    requested_ids = get_requested_township_ids(
        db,
        application_id,
    )

    require_admin_scope(
        db,
        admin,
        requested_ids,
    )

    payload = request.model_dump(
        mode="json"
    )

    payload["application_id"] = str(
        application_id
    )

    request_hash = calculate_request_hash(
        payload
    )

    cached = check_idempotency(
        db,
        actor_type="admin",
        actor_id=admin.admin_id,
        operation=DECISION_OPERATION,
        idempotency_key=idempotency_key,
        request_hash=request_hash,
    )

    if cached is not None:

        response = (
            ApplicationDecisionResponse
            .model_validate(
                cached.response_body
            )
        )

        db.commit()

        return response

    if application.status != "pending":

        raise APIError(
            "INVALID_TRANSITION",
            "Application has already been reviewed",
            409,
        )

    approved_ids = ()
    team_id = None

    now = datetime.now(timezone.utc)

    if request.decision == "approved":

        approved_ids = validate_approved_coverage(
            db,
            requested_ids,
            request.approved_township_ids,
        )

        require_admin_scope(
            db,
            admin,
            approved_ids,
        )

        team = create_team(
            db,
            application_id=application_id,
            organization_name=(
                application.organization_name
            ),
        )

        team_id = team.team_id

        create_team_coverage(
            db,
            team_id=team_id,
            township_ids=approved_ids,
            approved_by=admin.admin_id,
        )

    review = TeamVerificationReview(
        application_id=application_id,
        admin_id=admin.admin_id,
        decision=request.decision,
        reason=request.reason,
        approved_township_ids=list(
            approved_ids
        ),
        reviewed_at=now,
    )

    db.add(review)

    application.status = request.decision
    application.updated_at = now

    db.flush()

    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.admin_id,
        action=(
            "TEAM_APPLICATION_APPROVED"
            if request.decision == "approved"
            else "TEAM_APPLICATION_REJECTED"
        ),
        target_type="team_application",
        target_id=str(application_id),
        reason=request.reason,
        metadata={
            "review_id": str(review.review_id),
            "team_id": (
                str(team_id)
                if team_id is not None
                else None
            ),
            "approved_township_ids": list(
                approved_ids
            ),
        },
    )

    response = ApplicationDecisionResponse(
        application_id=application_id,
        decision=request.decision,
        team_id=team_id,
        reviewed_at_ms=int(
            now.timestamp() * 1000
        ),
    )

    save_idempotency_result(
        db,
        actor_type="admin",
        actor_id=admin.admin_id,
        operation=DECISION_OPERATION,
        idempotency_key=idempotency_key,
        request_hash=request_hash,
        response_status=200,
        response_body=response.model_dump(
            mode="json"
        ),
    )

    db.commit()

    return response
