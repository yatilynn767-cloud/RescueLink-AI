
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.administration import (
    RescueTeam,
    TeamCoverage,
    TeamMember,
)


def create_team(
    db: Session,
    *,
    application_id: UUID,
    organization_name: str,
) -> RescueTeam:

    team = RescueTeam(
        application_id=application_id,
        organization_name=organization_name,
        access_status="active",
        availability="unknown",
        resources=[],
    )

    db.add(team)
    db.flush()

    return team


def get_team(
    db: Session,
    team_id: UUID,
    *,
    for_update: bool = False,
) -> RescueTeam | None:

    statement = select(RescueTeam).where(
        RescueTeam.team_id == team_id
    )

    if for_update:
        statement = statement.with_for_update()

    statement = statement.execution_options(
        populate_existing=True
    )

    return db.scalar(statement)


def create_team_coverage(
    db: Session,
    *,
    team_id: UUID,
    township_ids: tuple[str, ...],
    approved_by: UUID,
) -> None:

    for township_id in township_ids:

        db.add(
            TeamCoverage(
                team_id=team_id,
                township_id=township_id,
                approved_by=approved_by,
                is_active=True,
            )
        )

    db.flush()


def list_teams(
    db: Session,
) -> list[RescueTeam]:

    statement = select(RescueTeam).order_by(
        RescueTeam.organization_name,
        RescueTeam.team_id,
    )

    return list(
        db.scalars(statement).all()
    )


def list_team_members(
    db: Session,
    team_id: UUID,
) -> list[TeamMember]:

    statement = (
        select(TeamMember)
        .where(
            TeamMember.team_id == team_id
        )
        .order_by(
            TeamMember.display_name,
            TeamMember.member_id,
        )
    )

    return list(
        db.scalars(statement).all()
    )
