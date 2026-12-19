from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.device_security import (
    RescueDevice,
)

from backend.app.models.offline_security import (
    Revocation,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.schemas.revocation_request import (
    RevocationTarget,
    validate_revocation_request,
)


class DeviceRevocationError(ValueError):
    pass


class DeviceNotFoundError(DeviceRevocationError):
    pass


class DeviceRevocationService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

    def revoke_device(
        self,
        *,
        admin_id: UUID,
        payload: dict,
        authorize_team: Callable[[UUID], None],
    ) -> Revocation:

        request = validate_revocation_request(payload)

        if request.target_type != RevocationTarget.DEVICE:
            raise DeviceRevocationError("Expected device target")

        if not isinstance(admin_id, UUID):

            raise DeviceRevocationError("Invalid administrator ID")

        device_id = request.target_id

        device = self.db.scalar(
            select(RescueDevice)
            .where(RescueDevice.device_id == device_id)
            .with_for_update()
        )

        if device is None:

            raise DeviceNotFoundError("Device not found")

        authorize_team(device.team_id)

        existing = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "device",
                Revocation.device_id == device_id,
            )
        )

        if existing is not None:

            if device.device_status != "revoked":

                raise DeviceRevocationError("Inconsistent device revocation state")

            return existing

        if device.device_status != "active":

            raise DeviceRevocationError("Invalid device state for revocation")

        now = datetime.now(timezone.utc)

        revocation = Revocation(
            revocation_id=uuid4(),
            target_type="device",
            credential_id=None,
            device_id=device_id,
            issuer_kid=None,
            team_id=None,
            admin_id=admin_id,
            reason=request.reason,
            effective_at=now,
        )

        device.device_status = "revoked"

        device.updated_at = now

        self.repository.add_revocation(revocation)

        self.db.flush()

        return revocation

    def is_device_revoked(
        self,
        device_id: str,
    ) -> bool:

        request = validate_revocation_request(
            {
                "target_type": "device",
                "target_id": device_id,
                "reason": "Internal status check",
            }
        )

        device = self.db.scalar(
            select(RescueDevice).where(RescueDevice.device_id == request.target_id)
        )

        if device is not None and device.device_status == "revoked":
            return True

        revocation = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "device",
                Revocation.device_id == request.target_id,
                Revocation.effective_at <= datetime.now(timezone.utc),
            )
        )

        return revocation is not None
