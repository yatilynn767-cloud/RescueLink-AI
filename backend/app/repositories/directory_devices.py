from datetime import datetime
from uuid import UUID

from sqlalchemy import select, or_
from sqlalchemy.orm import Session

from app.models.administration import (
    RescueTeam,
    TeamMember,
    TeamApplication,
)

from backend.app.models.device_security import (
    RescueDevice,
)

from backend.app.models.credentials import (
    DeviceCredential,
    IssuerKey,
)

from backend.app.models.offline_security import (
    Revocation,
)


class DirectoryDeviceRepository:

    def __init__(
        self,
        db: Session,
    ):
        self.db = db

    def get_active_devices(
        self,
        *,
        team_id: UUID,
    ) -> list[RescueDevice]:

        statement = (
            select(RescueDevice)
            .join(
                TeamMember,
                TeamMember.member_id == RescueDevice.member_id,
            )
            .join(
                RescueTeam,
                RescueTeam.team_id == RescueDevice.team_id,
            )
            .join(
                TeamApplication,
                TeamApplication.application_id == RescueTeam.application_id,
            )
            .where(
                RescueDevice.team_id == team_id,
                RescueDevice.device_status == "active",
                TeamMember.is_active.is_(True),
                TeamMember.team_id == team_id,
                RescueTeam.access_status == "active",
                TeamApplication.status == "approved",
            )
            .order_by(RescueDevice.device_id)
            .execution_options(populate_existing=True)
        )

        return list(self.db.scalars(statement).all())

    def get_latest_credential(
        self,
        *,
        device_id: str,
    ) -> DeviceCredential | None:

        statement = (
            select(DeviceCredential)
            .where(DeviceCredential.device_id == device_id)
            .order_by(
                DeviceCredential.issued_at.desc(),
                DeviceCredential.credential_id.desc(),
            )
            .limit(1)
            .execution_options(populate_existing=True)
        )

        return self.db.scalar(statement)

    def get_issuer_key(
        self,
        *,
        kid: str,
    ) -> IssuerKey | None:

        return self.db.get(
            IssuerKey,
            kid,
            populate_existing=True,
        )

    def is_revoked(
        self,
        *,
        team_id: UUID,
        device_id: str,
        credential_id: UUID,
        issuer_kid: str,
        now: datetime,
    ) -> bool:

        statement = (
            select(Revocation.revocation_id)
            .where(
                Revocation.effective_at <= now,
                or_(
                    Revocation.team_id == team_id,
                    Revocation.device_id == device_id,
                    Revocation.credential_id == credential_id,
                    Revocation.issuer_kid == issuer_kid,
                ),
            )
            .limit(1)
        )

        return self.db.scalar(statement) is not None
