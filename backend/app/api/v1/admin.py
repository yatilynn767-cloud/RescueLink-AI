from app.core.workflow_guard import require_development_workflow

from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
)

from app.api.dependencies import (
    Database,
    AdminPrincipal,
    get_current_admin,
)

from app.schemas.applications import (
    ApplicationDetailResponse,
    ApplicationListResponse,
    ApplicationDecisionRequest,
    ApplicationDecisionResponse,
)

from app.schemas.townships import (
    TownshipResponse,
    TownshipListResponse,
)

from app.schemas.teams import (
    TeamResponse,
    TeamListResponse,
)

from app.schemas.members import (
    MemberListResponse,
)

from app.services.applications import (
    get_admin_application,
    get_admin_applications,
    decide_application,
)

from app.services.townships import (
    list_townships,
)

from app.services.teams import (
    get_admin_team,
    get_admin_teams,
)

from app.services.members import (
    get_admin_team_members,
)


router = APIRouter(
    prefix="/admin",
    tags=["Administration"],
)


CurrentAdmin = Annotated[
    AdminPrincipal,
    Depends(get_current_admin),
]


IdempotencyKey = Annotated[
    UUID,
    Header(alias="Idempotency-Key"),
]


@router.get(
    "/townships",
    response_model=TownshipListResponse,
)
def admin_townships(
    db: Database,
    admin: CurrentAdmin,
):

    townships = list_townships(db)

    return TownshipListResponse(
        items=[
            TownshipResponse.model_validate(
                township
            )
            for township in townships
        ],
        total=len(townships),
    )


@router.get(
    "/team-applications",
    response_model=ApplicationListResponse,
)
def admin_applications(
    db: Database,
    admin: CurrentAdmin,
    status: Literal[
        "pending",
        "approved",
        "rejected",
    ] | None = None,
):

    return get_admin_applications(
        db,
        admin,
        status=status,
    )


@router.get(
    "/team-applications/{application_id}",
    response_model=ApplicationDetailResponse,
)
def admin_application_detail(
    application_id: UUID,
    db: Database,
    admin: CurrentAdmin,
):

    return get_admin_application(
        db,
        admin,
        application_id,
    )


@router.post(
    "/team-applications/{application_id}/decision",
    response_model=ApplicationDecisionResponse,
    dependencies=[Depends(require_development_workflow)],
)
def admin_application_decision(
    application_id: UUID,
    request: ApplicationDecisionRequest,
    db: Database,
    admin: CurrentAdmin,
    idempotency_key: IdempotencyKey,
):

    return decide_application(
        db,
        admin,
        application_id,
        request,
        idempotency_key,
    )


@router.get(
    "/teams",
    response_model=TeamListResponse,
)
def admin_teams(
    db: Database,
    admin: CurrentAdmin,
    access_status: Literal[
        "active",
        "suspended",
        "revoked",
    ] | None = None,
):

    return get_admin_teams(
        db,
        admin,
        access_status=access_status,
    )


@router.get(
    "/teams/{team_id}",
    response_model=TeamResponse,
)
def admin_team_detail(
    team_id: UUID,
    db: Database,
    admin: CurrentAdmin,
):

    return get_admin_team(
        db,
        admin,
        team_id,
    )


@router.get(
    "/teams/{team_id}/members",
    response_model=MemberListResponse,
)
def admin_team_members(
    team_id: UUID,
    db: Database,
    admin: CurrentAdmin,
):

    return get_admin_team_members(
        db,
        admin,
        team_id,
    )
