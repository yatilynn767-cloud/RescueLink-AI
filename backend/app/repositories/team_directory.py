from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.administration import (
    RescueTeam,
    TeamApplication,
    TeamCoverage,
    Township,
)

from backend.app.models.offline_security import (
    Revocation,
)


class TeamDirectoryRepository:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

    def get_boundary_dataset_versions(
        self,
    ) -> list[str]:

        statement = (
            select(Township.dataset_version)
            .distinct()
            .order_by(Township.dataset_version)
        )

        return list(self.db.scalars(statement).all())

    def get_eligible_teams(
        self,
        *,
        now: datetime,
    ) -> list[RescueTeam]:

        permanent_revocation = (
            select(Revocation.revocation_id)
            .where(
                Revocation.target_type == "team",
                Revocation.team_id == RescueTeam.team_id,
                Revocation.effective_at <= now,
            )
            .exists()
        )

        statement = (
            select(RescueTeam)
            .join(
                TeamApplication,
                TeamApplication.application_id == RescueTeam.application_id,
            )
            .where(
                RescueTeam.access_status == "active",
                TeamApplication.status == "approved",
                ~permanent_revocation,
            )
            .order_by(RescueTeam.team_id)
            .execution_options(populate_existing=True)
        )

        return list(self.db.scalars(statement).all())

    def get_approved_coverage(
        self,
        *,
        team_id: UUID,
    ) -> list[tuple[str, str]]:

        statement = (
            select(
                TeamCoverage.township_id,
                Township.dataset_version,
            )
            .join(
                Township,
                Township.township_id == TeamCoverage.township_id,
            )
            .where(
                TeamCoverage.team_id == team_id,
                TeamCoverage.is_active.is_(True),
            )
            .order_by(TeamCoverage.township_id)
        )

        return [(row[0], row[1]) for row in self.db.execute(statement).all()]
