from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select, or_
from sqlalchemy.orm import Session

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from app.core.errors import APIError
from app.services.authorization import (
    require_team_membership,
    get_approved_township_ids,
)

from backend.app.crypto.jws import (
    verify_compact_jws,
    CREDENTIAL_TYPE,
    JWSValidationError,
)
from backend.app.crypto.encoding import (
    b64url_encode,
)
from backend.app.models.credentials import (
    DeviceCredential,
    IssuerKey,
)
from backend.app.models.offline_security import (
    Revocation,
)
from backend.app.repositories.device_security import (
    DeviceSecurityRepository,
)
from backend.app.services.credential_signing import (
    to_unix_ms,
)


class CredentialRetrievalService:

    def __init__(self, db: Session):
        self.db = db
        self.repository = DeviceSecurityRepository(db)

    def _is_revoked(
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
                or_(
                    Revocation.team_id == team_id,
                    Revocation.device_id == device_id,
                    Revocation.credential_id == credential_id,
                    Revocation.issuer_kid == issuer_kid,
                ),
                Revocation.effective_at <= now,
            )
            .limit(1)
        )

        return self.db.scalar(statement) is not None

    def get_current_credential(
        self,
        *,
        authenticated_member_id: UUID,
        authorized_team_id: UUID,
        device_id: str,
    ) -> dict:

        require_team_membership(
            self.db,
            authenticated_member_id,
            authorized_team_id,
        )

        if (
            not isinstance(device_id, str)
            or len(device_id) != 64
            or any(char not in "0123456789abcdef" for char in device_id)
        ):
            raise APIError(
                "INVALID_REQUEST",
                "Invalid device ID",
                400,
            )

        device = self.repository.get_device(device_id)

        if (
            device is None
            or device.team_id != authorized_team_id
            or device.member_id != authenticated_member_id
        ):
            raise APIError(
                "NOT_FOUND",
                "Device not found",
                404,
            )

        if device.device_status != "active":
            raise APIError(
                "DEVICE_REVOKED",
                "Device is not active",
                403,
            )

        credential = self.repository.get_latest_credential(device_id)

        if credential is None:
            raise APIError(
                "NOT_FOUND",
                "Credential not found",
                404,
            )

        now = datetime.now(timezone.utc)

        if self._is_revoked(
            team_id=authorized_team_id,
            device_id=device_id,
            credential_id=credential.credential_id,
            issuer_kid=credential.issuer_kid,
            now=now,
        ):
            raise APIError(
                "DEVICE_REVOKED",
                "Credential has been revoked",
                403,
            )

        if credential.expires_at <= now:
            return {
                "status": "expired",
                "credential_jws": None,
            }

        if credential.not_before > now:
            return {
                "status": "not_yet_valid",
                "credential_jws": None,
            }

        issuer_key = self.db.get(
            IssuerKey,
            credential.issuer_kid,
            populate_existing=True,
        )

        if issuer_key is None:
            raise APIError(
                "INTERNAL_ERROR",
                "Issuer key unavailable",
                500,
            )

        if issuer_key.key_status == "revoked":
            raise APIError(
                "DEVICE_REVOKED",
                "Issuer key revoked",
                403,
            )

        if (
            issuer_key.purpose != "credential"
            or issuer_key.key_status not in ("active", "retired")
            or not (issuer_key.not_before <= now < issuer_key.expires_at)
            or credential.issued_at < issuer_key.not_before
            or credential.expires_at > issuer_key.expires_at
        ):
            raise APIError(
                "FORBIDDEN",
                "Issuer key is not eligible",
                403,
            )

        try:
            public_key = Ed25519PublicKey.from_public_bytes(issuer_key.public_key)

            verified_claims = verify_compact_jws(
                credential.credential_jws,
                {
                    issuer_key.kid: public_key,
                },
                expected_type=CREDENTIAL_TYPE,
            )

        except (ValueError, JWSValidationError):
            raise APIError(
                "INTERNAL_ERROR",
                "Credential verification failed",
                500,
            ) from None

        if verified_claims != credential.claims:
            raise APIError(
                "INTERNAL_ERROR",
                "Credential claims mismatch",
                500,
            )

        expected_claims = {
            "schema_version": 1,
            "issuer": "rescuelink-authority",
            "credential_id": str(credential.credential_id),
            "team_id": str(authorized_team_id),
            "device_id": device_id,
            "device_public_keys": {
                "s": b64url_encode(device.signing_public_key),
                "x": b64url_encode(device.exchange_public_key),
            },
            "issued_at_ms": to_unix_ms(credential.issued_at),
            "not_before_ms": to_unix_ms(credential.not_before),
            "expires_at_ms": to_unix_ms(credential.expires_at),
        }

        for name, value in expected_claims.items():

            if verified_claims.get(name) != value:
                raise APIError(
                    "INTERNAL_ERROR",
                    "Credential identity mismatch",
                    500,
                )

        coverage = get_approved_township_ids(
            self.db,
            authorized_team_id,
        )

        signed_coverage = verified_claims.get("coverage_township_ids")

        if (
            not coverage
            or not isinstance(signed_coverage, list)
            or not all(isinstance(item, str) for item in signed_coverage)
            or set(signed_coverage) != set(coverage)
        ):
            return {
                "status": "renewal_required",
                "credential_jws": None,
            }

        return {
            "credential_jws": (credential.credential_jws),
        }
