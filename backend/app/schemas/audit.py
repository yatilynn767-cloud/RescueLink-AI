
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel


class AuditLogResponse(BaseModel):

    audit_id: UUID
    actor_type: str
    actor_id: UUID
    action: str
    target_type: str
    target_id: str
    reason: str | None
    metadata: dict
    created_at: datetime


class AuditLogListResponse(BaseModel):

    items: list[AuditLogResponse]
    total: int
    limit: int
    offset: int
