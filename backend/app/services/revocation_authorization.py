from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError

from app.models.administration import (
    AdminUser,
    RescueTeam,
    TeamCoverage,
)

from app.services.authorization import (
    require_admin_scope,
)

from backend.app.models.credentials import (
    DeviceCredential,
)

from backend.app.models.device_security import (
    RescueDevice,
)


class RevocationAuthorizationService:

    def __init__(
        self,
        db: Session,
        admin: AdminPrincipal,
    ):
        self.db = db
        self.admin = admin

    def require_global_admin(self) -> None:

        account = self.db.get(
            AdminUser,
            self.admin.admin_id,
            populate_existing=True,
        )

        if account is None or not account.is_active or account.role != "super_admin":
            raise APIError(
                "FORBIDDEN",
                "Super administrator access required",
                403,
            )

    def authorize_team(
        self,
        team_id: UUID,
    ) -> None:

        team = self.db.get(
            RescueTeam,
            team_id,
            populate_existing=True,
        )

        if team is None:
            raise APIError(
                "NOT_FOUND",
                "Team not found",
                404,
            )

        statement = select(TeamCoverage.township_id).where(
            TeamCoverage.team_id == team_id,
            TeamCoverage.is_active.is_(True),
        )

        township_ids = tuple(self.db.scalars(statement).all())

        require_admin_scope(
            self.db,
            self.admin,
            township_ids,
        )

    def authorize_device(
        self,
        device_id: str,
    ) -> None:

        device = self.db.get(
            RescueDevice,
            device_id,
            populate_existing=True,
        )

        if device is None:
            raise APIError(
                "NOT_FOUND",
                "Device not found",
                404,
            )

        self.authorize_team(device.team_id)

    def authorize_credential(
        self,
        credential_id: UUID,
    ) -> None:

        credential = self.db.get(
            DeviceCredential,
            credential_id,
            populate_existing=True,
        )

        if credential is None:
            raise APIError(
                "NOT_FOUND",
                "Credential not found",
                404,
            )

        self.authorize_device(credential.device_id)
