
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Query,
)

from app.api.dependencies import (
    Database,
    AdminPrincipal,
    get_current_admin,
)

from app.schemas.audit import (
    AuditLogListResponse,
)

from app.services.audit import (
    get_audit_logs,
)


router = APIRouter(
    prefix="/admin",
    tags=["Administration Audit"],
)


CurrentAdmin = Annotated[
    AdminPrincipal,
    Depends(get_current_admin),
]


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
)
def admin_audit_logs(
    db: Database,
    admin: CurrentAdmin,
    action: Annotated[
        str | None,
        Query(max_length=100),
    ] = None,
    actor_id: UUID | None = None,
    target_type: Annotated[
        str | None,
        Query(max_length=50),
    ] = None,
    target_id: Annotated[
        str | None,
        Query(max_length=200),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=100),
    ] = 50,
    offset: Annotated[
        int,
        Query(ge=0),
    ] = 0,
):

    return get_audit_logs(
        db,
        admin,
        action=action,
        actor_id=actor_id,
        target_type=target_type,
        target_id=target_id,
        limit=limit,
        offset=offset,
    )
