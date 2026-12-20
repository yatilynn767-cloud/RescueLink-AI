from app.core.workflow_guard import require_development_workflow

from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
)

from app.api.dependencies import (
    Database,
    AdminPrincipal,
    get_current_admin,
)

from app.schemas.members import (
    MemberCreateRequest,
    MemberResponse,
)

from app.services.members import (
    create_team_member,
)


router = APIRouter(
    prefix="/admin",
    tags=["Team Member Management"],
)


CurrentAdmin = Annotated[
    AdminPrincipal,
    Depends(get_current_admin),
]


@router.post(
    "/teams/{team_id}/members",
    response_model=MemberResponse,
    dependencies=[Depends(require_development_workflow)],
    status_code=201,
)
def admin_create_member(
    team_id: UUID,
    request: MemberCreateRequest,
    db: Database,
    admin: CurrentAdmin,
):

    return create_team_member(
        db,
        admin,
        team_id,
        request,
    )
