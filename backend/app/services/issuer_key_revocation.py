from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.credentials import (
    IssuerKey,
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


class IssuerKeyRevocationError(ValueError):
    pass


class IssuerKeyNotFoundError(IssuerKeyRevocationError):
    pass


class IssuerKeyRevocationService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

    def revoke_issuer_key(
        self,
        *,
        admin_id: UUID,
        payload: dict,
        authorize_global_admin: Callable[[], None],
    ) -> Revocation:

        request = validate_revocation_request(payload)

        if request.target_type != RevocationTarget.ISSUER_KEY:
            raise IssuerKeyRevocationError("Expected issuer key target")

        if not isinstance(admin_id, UUID):

            raise IssuerKeyRevocationError("Invalid administrator ID")

        # Issuer keys affect multiple teams.
        # Require global authorization.

        authorize_global_admin()

        kid = request.target_id

        issuer_key = self.db.scalar(
            select(IssuerKey).where(IssuerKey.kid == kid).with_for_update()
        )

        if issuer_key is None:

            raise IssuerKeyNotFoundError("Issuer key not found")

        if issuer_key.purpose not in {
            "credential",
            "revocation",
            "directory",
        }:

            raise IssuerKeyRevocationError("Unsupported issuer key purpose")

        existing = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "issuer_key",
                Revocation.issuer_kid == kid,
            )
        )

        if existing is not None:

            if issuer_key.key_status != "revoked":

                raise IssuerKeyRevocationError("Inconsistent issuer revocation state")

            return existing

        if issuer_key.key_status not in {
            "active",
            "retired",
        }:

            raise IssuerKeyRevocationError("Invalid issuer key state")

        now = datetime.now(timezone.utc)

        revocation = Revocation(
            revocation_id=uuid4(),
            target_type="issuer_key",
            credential_id=None,
            device_id=None,
            issuer_kid=kid,
            team_id=None,
            admin_id=admin_id,
            reason=request.reason,
            effective_at=now,
        )

        issuer_key.key_status = "revoked"

        self.repository.add_revocation(revocation)

        self.db.flush()

        return revocation

    def is_issuer_key_revoked(
        self,
        kid: str,
    ) -> bool:

        request = validate_revocation_request(
            {
                "target_type": "issuer_key",
                "target_id": kid,
                "reason": "Internal status check",
            }
        )

        issuer_key = self.db.scalar(
            select(IssuerKey).where(IssuerKey.kid == request.target_id)
        )

        if issuer_key is not None and issuer_key.key_status == "revoked":
            return True

        revocation = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "issuer_key",
                Revocation.issuer_kid == request.target_id,
                Revocation.effective_at <= datetime.now(timezone.utc),
            )
        )

        return revocation is not None
