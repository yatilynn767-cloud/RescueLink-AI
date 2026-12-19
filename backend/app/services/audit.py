
from uuid import UUID

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError

from app.models.administration import (
    AdminUser,
    AuditLog,
)

from app.schemas.audit import (
    AuditLogResponse,
    AuditLogListResponse,
)


def record_audit(
    db: Session,
    *,
    actor_type: str,
    actor_id: UUID,
    action: str,
    target_type: str,
    target_id: str,
    reason: str | None = None,
    metadata: dict | None = None,
) -> None:

    audit = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        reason=reason,
        event_metadata=(
            metadata if metadata is not None else {}
        ),
    )

    db.add(audit)
    db.flush()


def get_audit_logs(
    db: Session,
    admin: AdminPrincipal,
    *,
    action: str | None = None,
    actor_id: UUID | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> AuditLogListResponse:

    account = db.get(
        AdminUser,
        admin.admin_id,
        populate_existing=True,
    )

    if (
        account is None
        or not account.is_active
        or account.role != "super_admin"
    ):

        raise APIError(
            "FORBIDDEN",
            "Audit logs require super admin access",
            403,
        )

    if not 1 <= limit <= 100 or offset < 0:

        raise APIError(
            "INVALID_REQUEST",
            "Invalid pagination parameters",
            400,
        )

    filters = []

    if action is not None:
        filters.append(
            AuditLog.action == action
        )

    if actor_id is not None:
        filters.append(
            AuditLog.actor_id == actor_id
        )

    if target_type is not None:
        filters.append(
            AuditLog.target_type == target_type
        )

    if target_id is not None:
        filters.append(
            AuditLog.target_id == target_id
        )

    total = db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(*filters)
    )

    statement = (
        select(AuditLog)
        .where(*filters)
        .order_by(
            AuditLog.created_at.desc(),
            AuditLog.audit_id.desc(),
        )
        .limit(limit)
        .offset(offset)
    )

    logs = db.scalars(statement).all()

    items = [
        AuditLogResponse(
            audit_id=log.audit_id,
            actor_type=log.actor_type,
            actor_id=log.actor_id,
            action=log.action,
            target_type=log.target_type,
            target_id=log.target_id,
            reason=log.reason,
            metadata=log.event_metadata,
            created_at=log.created_at,
        )
        for log in logs
    ]

    return AuditLogListResponse(
        items=items,
        total=total or 0,
        limit=limit,
        offset=offset,
    )
