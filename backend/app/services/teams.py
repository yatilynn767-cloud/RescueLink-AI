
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
    list_teams,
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


def get_admin_teams(
    db: Session,
    admin: AdminPrincipal,
    access_status: str | None = None,
) -> TeamListResponse:

    teams = list_teams(db)

    items = []

    for team in teams:

        if (
            access_status is not None
            and team.access_status
            != access_status
        ):
            continue

        try:

            require_team_admin_scope(
                db,
                admin,
                team.team_id,
            )

        except APIError as error:

            if error.status_code == 403:
                continue

            raise

        items.append(
            build_team_response(
                db,
                team,
            )
        )

    return TeamListResponse(
        items=items,
        total=len(items),
    )
