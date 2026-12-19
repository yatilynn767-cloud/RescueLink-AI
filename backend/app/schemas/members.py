
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    field_validator,
)


class MemberCreateRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
    )

    email: EmailStr

    display_name: str = Field(
        min_length=1,
        max_length=200,
    )

    password: SecretStr

    role: Literal["member"] = "member"

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, value):

        value = value.strip()

        if not value:
            raise ValueError(
                "Display name is required"
            )

        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value):

        password = value.get_secret_value()

        if not 12 <= len(password) <= 1024:
            raise ValueError(
                "Password must contain 12 to 1024 characters"
            )

        return value


class MemberResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    member_id: UUID
    team_id: UUID

    email: EmailStr
    display_name: str
    role: str
    is_active: bool

    created_at: datetime
    updated_at: datetime


class MemberListResponse(BaseModel):

    items: list[MemberResponse]
    total: int
