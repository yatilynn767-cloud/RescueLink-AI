
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    model_validator,
)


class PersonInCharge(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    name: str = Field(min_length=1, max_length=200)
    email: EmailStr
    phone: str = Field(min_length=3, max_length=50)


class TeamApplicationRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    organization_name: str = Field(
        min_length=1,
        max_length=200,
    )

    requested_township_ids: list[str] = Field(
        min_length=1,
        max_length=100,
    )

    person_in_charge: PersonInCharge


class TeamApplicationResponse(BaseModel):

    application_id: UUID
    status: Literal["pending"] = "pending"


class ApplicationDetailResponse(BaseModel):

    application_id: UUID
    organization_name: str
    person_in_charge: PersonInCharge
    requested_township_ids: list[str]

    status: Literal[
        "pending",
        "approved",
        "rejected",
    ]

    submitted_at: datetime
    updated_at: datetime


class ApplicationListResponse(BaseModel):

    items: list[ApplicationDetailResponse]
    total: int


class ApplicationDecisionRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    decision: Literal["approved", "rejected"]

    approved_township_ids: list[str] = Field(
        default_factory=list,
        max_length=100,
    )

    reason: str = Field(
        min_length=1,
        max_length=2000,
    )

    @model_validator(mode="after")
    def validate_decision(self):

        if (
            self.decision == "approved"
            and not self.approved_township_ids
        ):
            raise ValueError(
                "Approved coverage is required"
            )

        if (
            self.decision == "rejected"
            and self.approved_township_ids
        ):
            raise ValueError(
                "Rejected applications cannot have approved coverage"
            )

        return self


class ApplicationDecisionResponse(BaseModel):

    application_id: UUID
    decision: Literal["approved", "rejected"]
    team_id: UUID | None = None
    reviewed_at_ms: int
