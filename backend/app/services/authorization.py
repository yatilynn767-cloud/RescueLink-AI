from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError
from app.models.administration import (
    AdminUser,
    AdminTownshipScope,
    RescueTeam,
    TeamCoverage,
    TeamMember,
)


def require_active_team(
    db: Session,
    team_id: UUID,
) -> None:
    team = db.get(RescueTeam, team_id, populate_existing=True)

    if team is None or team.access_status != "active":
        raise APIError(
            "FORBIDDEN",
            "Team is not active",
            403,
        )


def require_team_membership(
    db: Session,
    member_id: UUID,
    team_id: UUID,
) -> None:
    member = db.get(TeamMember, member_id, populate_existing=True)

    if (
        member is None
        or not member.is_active
        or member.team_id != team_id
    ):
        raise APIError(
            "FORBIDDEN",
            "Invalid team membership",
            403,
        )

    require_active_team(db, team_id)


def get_approved_township_ids(
    db: Session,
    team_id: UUID,
) -> tuple[str, ...]:
    require_active_team(db, team_id)

    statement = (
        select(TeamCoverage.township_id)
        .where(
            TeamCoverage.team_id == team_id,
            TeamCoverage.is_active.is_(True),
        )
        .order_by(TeamCoverage.township_id)
    )

    return tuple(db.scalars(statement).all())


def require_admin_scope(
    db: Session,
    admin: AdminPrincipal,
    township_ids: Sequence[str],
) -> None:
    account = db.get(AdminUser, admin.admin_id, populate_existing=True)

    if account is None or not account.is_active:
        raise APIError(
            "FORBIDDEN",
            "Administrator is inactive",
            403,
        )

    if account.role == "super_admin":
        return

    if account.role != "regional_admin":
        raise APIError(
            "FORBIDDEN",
            "Invalid administrator role",
            403,
        )

    requested = set(township_ids)

    allowed = set(
        db.scalars(
            select(AdminTownshipScope.township_id)
            .where(
                AdminTownshipScope.admin_id
                == admin.admin_id
            )
        ).all()
    )

    if not requested or not requested.issubset(allowed):
        raise APIError(
            "FORBIDDEN",
            "Outside administrator township scope",
            403,
        )
