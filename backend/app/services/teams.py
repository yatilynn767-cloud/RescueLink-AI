from app.services.list_queries import page, scoped_statement, load_scoped_coverage
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError

from app.models.administration import (
    RescueTeam,
    TeamCoverage,
)

from app.repositories.teams import (
    get_team,
)

from app.schemas.teams import (
    TeamResponse,
    TeamListResponse,
)

from app.services.authorization import (
    require_admin_scope,
)


def get_team_coverage_ids(
    db: Session,
    team_id: UUID,
    *,
    active_only: bool = True,
) -> tuple[str, ...]:

    statement = select(
        TeamCoverage.township_id
    ).where(
        TeamCoverage.team_id == team_id
    )

    if active_only:

        statement = statement.where(
            TeamCoverage.is_active.is_(True)
        )

    statement = statement.order_by(
        TeamCoverage.township_id
    )

    return tuple(
        db.scalars(statement).all()
    )


def require_team_admin_scope(
    db: Session,
    admin: AdminPrincipal,
    team_id: UUID,
) -> None:

    township_ids = get_team_coverage_ids(
        db,
        team_id,
        active_only=False,
    )

    require_admin_scope(
        db,
        admin,
        township_ids,
    )


def build_team_response(
    db: Session,
    team: RescueTeam,
) -> TeamResponse:

    coverage = get_team_coverage_ids(
        db,
        team.team_id,
    )

    return team_response(team, coverage)


def team_response(team, coverage):
    return TeamResponse(
        team_id=team.team_id,
        application_id=team.application_id,
        organization_name=team.organization_name,
        access_status=team.access_status,
        availability=team.availability,
        availability_reported_at=(
            team.availability_reported_at
        ),
        coverage_township_ids=list(
            coverage
        ),
        resources=team.resources,
        created_at=team.created_at,
        updated_at=team.updated_at,
    )


def get_admin_team(
    db: Session,
    admin: AdminPrincipal,
    team_id: UUID,
) -> TeamResponse:

    team = get_team(
        db,
        team_id,
    )

    if team is None:

        raise APIError(
            "NOT_FOUND",
            "Rescue team not found",
            404,
        )

    require_team_admin_scope(
        db,
        admin,
        team_id,
    )

    return build_team_response(
        db,
        team,
    )


def get_admin_teams(db: Session, admin: AdminPrincipal, access_status: str | None = None, *, search: str | None = None, township_id: str | None = None, limit: int | None = None, offset: int = 0) -> TeamListResponse:
    statement = scoped_statement(select(RescueTeam), admin, TeamCoverage, TeamCoverage.team_id, RescueTeam.team_id)
    if access_status is not None:
        statement = statement.where(RescueTeam.access_status == access_status)
    if search is not None:
        statement = statement.where(RescueTeam.organization_name.icontains(search, autoescape=True))
    if township_id is not None:
        statement = statement.where(select(1).select_from(TeamCoverage).where(TeamCoverage.team_id == RescueTeam.team_id, TeamCoverage.township_id == township_id , TeamCoverage.is_active.is_(True)).exists())
    rows, total = page(db, statement, (RescueTeam.organization_name, RescueTeam.team_id), limit, offset)
    records = load_scoped_coverage(db, admin, rows, RescueTeam, TeamCoverage, RescueTeam.team_id, TeamCoverage.team_id, active_only=True)
    return TeamListResponse(items=[team_response(row, coverage) for row, coverage in records], total=total)
