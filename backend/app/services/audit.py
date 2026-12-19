
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.administration import AuditLog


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
