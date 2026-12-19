from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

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

from backend.app.schemas.revocation_request import (
    RevocationTarget,
    validate_revocation_request,
)


class CredentialRevocationError(ValueError):
    pass


class CredentialNotFoundError(CredentialRevocationError):
    pass


class CredentialRevocationService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

    def revoke_credential(
        self,
        *,
        admin_id: UUID,
        payload: dict,
        authorize_team: Callable[[UUID], None],
    ) -> Revocation:

        request = validate_revocation_request(payload)

        if request.target_type != RevocationTarget.CREDENTIAL:
            raise CredentialRevocationError("Expected credential target")

        if not isinstance(admin_id, UUID):

            raise CredentialRevocationError("Invalid administrator ID")

        credential_id = UUID(request.target_id)

        credential = self.db.scalar(
            select(DeviceCredential)
            .where(DeviceCredential.credential_id == credential_id)
            .with_for_update()
        )

        if credential is None:

            raise CredentialNotFoundError("Credential not found")

        device = self.db.scalar(
            select(RescueDevice).where(RescueDevice.device_id == credential.device_id)
        )

        if device is None:

            raise CredentialRevocationError("Credential device not found")

        # Authorization must raise an exception
        # if the administrator lacks permission.

        authorize_team(device.team_id)

        existing = self.db.scalar(
            select(Revocation).where(Revocation.credential_id == credential_id)
        )

        if existing is not None:

            return existing

        revocation = Revocation(
            revocation_id=uuid4(),
            target_type="credential",
            credential_id=credential_id,
            device_id=None,
            issuer_kid=None,
            team_id=None,
            admin_id=admin_id,
            reason=request.reason,
            effective_at=datetime.now(timezone.utc),
        )

        self.repository.add_revocation(revocation)

        return revocation

    def is_credential_revoked(
        self,
        credential_id: UUID,
        *,
        now: datetime | None = None,
    ) -> bool:

        if now is None:

            now = datetime.now(timezone.utc)

        if now.tzinfo is None or now.utcoffset() is None:
            raise CredentialRevocationError("Timezone-aware timestamp required")

        revocation = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "credential",
                Revocation.credential_id == credential_id,
                Revocation.effective_at <= now,
            )
        )

        return revocation is not None
