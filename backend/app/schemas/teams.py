
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel


class TeamResponse(BaseModel):

    team_id: UUID
    application_id: UUID
    organization_name: str

    access_status: Literal[
        "active",
        "suspended",
        "revoked",
    ]

    availability: Literal[
        "available",
        "unavailable",
        "unknown",
    ]

    availability_reported_at: datetime | None

    coverage_township_ids: list[str]

    resources: list

    created_at: datetime
    updated_at: datetime


class TeamListResponse(BaseModel):

    items: list[TeamResponse]
    total: int
