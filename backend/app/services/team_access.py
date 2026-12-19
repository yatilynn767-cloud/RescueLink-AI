from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.administration import (
    RescueTeam,
)

from backend.app.models.credentials import (
    DeviceCredential,
)

from backend.app.models.device_security import (
    RescueDevice,
)

from backend.app.models.offline_security import (
    Revocation,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.schemas.team_access_request import (
    TeamAccessAction,
    validate_team_access_request,
)

from backend.app.schemas.revocation_request import (
    RevocationTarget,
    validate_revocation_request,
)


class TeamAccessError(ValueError):
    pass


class TeamNotFoundError(TeamAccessError):
    pass


class InvalidTeamTransitionError(TeamAccessError):
    pass


@dataclass(frozen=True, slots=True)
class TeamAccessResult:

    team_id: UUID

    previous_status: str

    access_status: str

    revoked_credential_count: int

    effective_at: datetime


class TeamAccessService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

    def _lock_team(
        self,
        team_id: UUID,
    ) -> RescueTeam:

        if not isinstance(team_id, UUID):

            raise TeamAccessError("Invalid team ID")

        team = self.db.scalar(
            select(RescueTeam)
            .where(RescueTeam.team_id == team_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if team is None:

            raise TeamNotFoundError("Team not found")

        return team

    def _get_permanent_revocation(
        self,
        team_id: UUID,
    ) -> Revocation | None:

        return self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "team",
                Revocation.team_id == team_id,
            )
        )

    def _revoke_outstanding_credentials(
        self,
        *,
        team_id: UUID,
        admin_id: UUID,
        reason: str,
        now: datetime,
    ) -> int:

        statement = (
            select(DeviceCredential)
            .join(
                RescueDevice,
                RescueDevice.device_id == DeviceCredential.device_id,
            )
            .where(
                RescueDevice.team_id == team_id,
                DeviceCredential.expires_at > now,
            )
            .order_by(DeviceCredential.credential_id)
            .with_for_update(of=DeviceCredential)
        )

        credentials = self.db.scalars(statement).all()

        revoked_count = 0

        for credential in credentials:

            existing = self.db.scalar(
                select(Revocation).where(
                    Revocation.target_type == "credential",
                    Revocation.credential_id == credential.credential_id,
                )
            )

            if existing is not None:

                continue

            revocation = Revocation(
                revocation_id=uuid4(),
                target_type="credential",
                credential_id=(credential.credential_id),
                device_id=None,
                issuer_kid=None,
                team_id=None,
                admin_id=admin_id,
                reason=reason,
                effective_at=now,
            )

            self.repository.add_revocation(revocation)

            revoked_count += 1

        return revoked_count

    def change_access(
        self,
        *,
        team_id: UUID,
        admin_id: UUID,
        payload: dict,
        authorize_team: Callable[[UUID], None],
    ) -> TeamAccessResult:

        request = validate_team_access_request(payload)

        if not isinstance(admin_id, UUID):

            raise TeamAccessError("Invalid administrator ID")

        team = self._lock_team(team_id)

        authorize_team(team_id)

        previous_status = team.access_status

        permanent_revocation = self._get_permanent_revocation(team_id)

        if previous_status == "revoked" or permanent_revocation is not None:

            raise InvalidTeamTransitionError("Permanently revoked team")

        now = datetime.now(timezone.utc)

        revoked_count = 0

        if request.action == TeamAccessAction.SUSPEND:

            if previous_status != "active":

                raise InvalidTeamTransitionError("Only active teams can be suspended")

            team.access_status = "suspended"

            revoked_count = self._revoke_outstanding_credentials(
                team_id=team_id,
                admin_id=admin_id,
                reason=request.reason,
                now=now,
            )

        elif request.action == TeamAccessAction.REINSTATE:

            if previous_status != "suspended":

                raise InvalidTeamTransitionError(
                    "Only suspended teams can be reinstated"
                )

            team.access_status = "active"

            # Old credential revocations remain.
            # Never delete permanent revocations.

        self.db.flush()

        return TeamAccessResult(
            team_id=team_id,
            previous_status=previous_status,
            access_status=team.access_status,
            revoked_credential_count=revoked_count,
            effective_at=now,
        )

    def revoke_team(
        self,
        *,
        admin_id: UUID,
        payload: dict,
        authorize_team: Callable[[UUID], None],
    ) -> Revocation:

        request = validate_revocation_request(payload)

        if request.target_type != RevocationTarget.TEAM:

            raise TeamAccessError("Expected team revocation target")

        if not isinstance(admin_id, UUID):

            raise TeamAccessError("Invalid administrator ID")

        team_id = UUID(request.target_id)

        team = self._lock_team(team_id)

        authorize_team(team_id)

        existing = self._get_permanent_revocation(team_id)

        if existing is not None:

            if team.access_status != "revoked":

                raise TeamAccessError("Inconsistent team revocation state")

            return existing

        if team.access_status not in {
            "active",
            "suspended",
        }:

            raise InvalidTeamTransitionError("Invalid team state for revocation")

        now = datetime.now(timezone.utc)

        team.access_status = "revoked"

        self._revoke_outstanding_credentials(
            team_id=team_id,
            admin_id=admin_id,
            reason=request.reason,
            now=now,
        )

        revocation = Revocation(
            revocation_id=uuid4(),
            target_type="team",
            credential_id=None,
            device_id=None,
            issuer_kid=None,
            team_id=team_id,
            admin_id=admin_id,
            reason=request.reason,
            effective_at=now,
        )

        self.repository.add_revocation(revocation)

        self.db.flush()

        return revocation
