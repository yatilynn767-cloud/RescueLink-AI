
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.administration import (
    AdminUser,
    AuthSession,
    RescueTeam,
    TeamMember,
)


bearer = HTTPBearer(auto_error=False)

Database = Annotated[Session, Depends(get_db)]

BearerCredentials = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(bearer),
]


@dataclass(frozen=True)
class AdminPrincipal:
    admin_id: UUID
    role: str


@dataclass(frozen=True)
class MemberPrincipal:
    member_id: UUID
    team_id: UUID
    role: str


def unauthenticated():
    return APIError(
        "UNAUTHENTICATED",
        "Authentication required",
        401,
    )


def get_current_session(
    db: Database,
    credentials: BearerCredentials,
) -> AuthSession:
    if credentials is None:
        raise unauthenticated()

    try:
        payload = decode_access_token(
            credentials.credentials
        )
    except jwt.InvalidTokenError:
        raise unauthenticated() from None

    session = db.get(
        AuthSession,
        UUID(payload["sid"]),
    )

    now = datetime.now(timezone.utc)

    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= now
    ):
        raise unauthenticated()

    account_id = UUID(payload["sub"])

    if payload["account_type"] == "admin":
        if session.admin_id != account_id:
            raise unauthenticated()
    else:
        if session.member_id != account_id:
            raise unauthenticated()

    return session


CurrentSession = Annotated[
    AuthSession,
    Depends(get_current_session),
]


def get_current_admin(
    db: Database,
    session: CurrentSession,
) -> AdminPrincipal:
    if session.admin_id is None:
        raise APIError(
            "FORBIDDEN",
            "Administrator access required",
            403,
        )

    admin = db.get(AdminUser, session.admin_id)

    if admin is None or not admin.is_active:
        raise unauthenticated()

    return AdminPrincipal(
        admin_id=admin.admin_id,
        role=admin.role,
    )


def get_current_member(
    db: Database,
    session: CurrentSession,
) -> MemberPrincipal:
    if session.member_id is None:
        raise APIError(
            "FORBIDDEN",
            "Team member access required",
            403,
        )

    member = db.get(TeamMember, session.member_id)

    if member is None or not member.is_active:
        raise unauthenticated()

    team = db.get(RescueTeam, member.team_id)

    if team is None or team.access_status != "active":
        raise APIError(
            "FORBIDDEN",
            "Team access is unavailable",
            403,
        )

    return MemberPrincipal(
        member_id=member.member_id,
        team_id=member.team_id,
        role=member.role,
    )
