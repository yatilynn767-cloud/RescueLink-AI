from app.core.workflow_guard import require_development_workflow

from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    Query,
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
    search: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    limit: Annotated[int | None, Query(ge=1, le=100)] = None,
    offset: Annotated[int, Query(ge=0, le=2147483647)] = 0,
    township_id: Annotated[str | None, Query(min_length=1, max_length=200)] = None,

):

    return get_admin_applications(
        db,
        admin,
        status=status,
        search=search, limit=limit, offset=offset,
        township_id=township_id,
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
    search: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    limit: Annotated[int | None, Query(ge=1, le=100)] = None,
    offset: Annotated[int, Query(ge=0, le=2147483647)] = 0,
    township_id: Annotated[str | None, Query(min_length=1, max_length=200)] = None,

):

    return get_admin_teams(
        db,
        admin,
        access_status=access_status,
        search=search, limit=limit, offset=offset,
        township_id=township_id,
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
    search: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    limit: Annotated[int | None, Query(ge=1, le=100)] = None,
    offset: Annotated[int, Query(ge=0, le=2147483647)] = 0,
    is_active: bool | None = None,

):

    return get_admin_team_members(
        db,
        admin,
        team_id,
        search=search, limit=limit, offset=offset,
        is_active=is_active,
    )
