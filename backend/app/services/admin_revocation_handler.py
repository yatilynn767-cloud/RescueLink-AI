from uuid import UUID

from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.schemas.revocation_request import (
    validate_revocation_request,
    RevocationTarget,
    RevocationValidationError,
)

from backend.app.schemas.team_access_request import (
    validate_team_access_request,
    TeamAccessValidationError,
)

from backend.app.services.credential_revocation import (
    CredentialRevocationService,
    CredentialNotFoundError,
    CredentialRevocationError,
)

from backend.app.services.device_revocation import (
    DeviceRevocationService,
    DeviceNotFoundError,
    DeviceRevocationError,
)

from backend.app.services.issuer_key_revocation import (
    IssuerKeyRevocationService,
    IssuerKeyNotFoundError,
    IssuerKeyRevocationError,
)

from backend.app.services.team_access import (
    TeamAccessService,
    TeamAccessError,
    TeamNotFoundError,
    InvalidTeamTransitionError,
)

from backend.app.services.revocation_authorization import (
    RevocationAuthorizationService,
)

from backend.app.services.revocation_operation import (
    RevocationOperationService,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)


class AdminRevocationHandler:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db

        self.operations = RevocationOperationService(
            db,
            trusted_root,
            key_provider,
        )

        self.credentials = CredentialRevocationService(db)

        self.devices = DeviceRevocationService(db)

        self.issuer_keys = IssuerKeyRevocationService(db)

        self.teams = TeamAccessService(db)

    def revoke(
        self,
        *,
        admin: AdminPrincipal,
        idempotency_key: UUID,
        payload: dict,
    ) -> JSONResponse:

        try:

            request = validate_revocation_request(payload)

            authorization = RevocationAuthorizationService(
                self.db,
                admin,
            )

            target_type = request.target_type

            target_id = str(request.target_id)

            normalized_payload = {
                "target_type": target_type.value,
                "target_id": target_id,
                "reason": request.reason,
            }

            def authorize():

                if target_type == RevocationTarget.CREDENTIAL:

                    authorization.authorize_credential(UUID(target_id))

                elif target_type == RevocationTarget.DEVICE:

                    authorization.authorize_device(target_id)

                else:

                    authorization.require_global_admin()

            def mutate():

                if target_type == RevocationTarget.CREDENTIAL:

                    revocation = self.credentials.revoke_credential(
                        admin_id=admin.admin_id,
                        payload=normalized_payload,
                        authorize_team=authorization.authorize_team,
                    )

                elif target_type == RevocationTarget.DEVICE:

                    revocation = self.devices.revoke_device(
                        admin_id=admin.admin_id,
                        payload=normalized_payload,
                        authorize_team=authorization.authorize_team,
                    )

                elif target_type == RevocationTarget.ISSUER_KEY:

                    revocation = self.issuer_keys.revoke_issuer_key(
                        admin_id=admin.admin_id,
                        payload=normalized_payload,
                        authorize_global_admin=(authorization.require_global_admin),
                    )

                elif target_type == RevocationTarget.TEAM:

                    revocation = self.teams.revoke_team(
                        admin_id=admin.admin_id,
                        payload=normalized_payload,
                        authorize_team=(
                            lambda team_id: authorization.require_global_admin()
                        ),
                    )

                else:

                    raise APIError(
                        "INVALID_REQUEST",
                        "Unsupported revocation target",
                        400,
                    )

                return {
                    "revocation_id": str(revocation.revocation_id),
                    "effective_at_ms": to_unix_ms(revocation.effective_at),
                }

            result = self.operations.execute(
                admin=admin,
                idempotency_key=idempotency_key,
                operation="admin_revocation",
                target_type=target_type.value,
                target_id=target_id,
                reason=request.reason,
                payload=normalized_payload,
                authorize=authorize,
                mutate=mutate,
            )

            return JSONResponse(
                status_code=result.status_code,
                content=result.body,
                headers={
                    "Cache-Control": "no-store",
                },
            )

        except Exception as error:

            self.db.rollback()

            self._raise_api_error(error)

    def change_team_access(
        self,
        *,
        admin: AdminPrincipal,
        team_id: UUID,
        idempotency_key: UUID,
        payload: dict,
    ) -> JSONResponse:

        try:

            request = validate_team_access_request(payload)

            authorization = RevocationAuthorizationService(
                self.db,
                admin,
            )

            normalized_payload = {
                "action": request.action.value,
                "reason": request.reason,
            }

            def mutate():

                result = self.teams.change_access(
                    team_id=team_id,
                    admin_id=admin.admin_id,
                    payload=normalized_payload,
                    authorize_team=(
                        lambda authorized_team_id: authorization.require_global_admin()
                    ),
                )

                return {
                    "team_id": str(result.team_id),
                    "access_status": result.access_status,
                    "effective_at_ms": to_unix_ms(result.effective_at),
                    "revoked_credential_count": (result.revoked_credential_count),
                }

            result = self.operations.execute(
                admin=admin,
                idempotency_key=idempotency_key,
                operation="admin_team_access",
                target_type="team",
                target_id=str(team_id),
                reason=request.reason,
                payload=normalized_payload,
                authorize=authorization.require_global_admin,
                mutate=mutate,
            )

            return JSONResponse(
                status_code=result.status_code,
                content=result.body,
                headers={
                    "Cache-Control": "no-store",
                },
            )

        except Exception as error:

            self.db.rollback()

            self._raise_api_error(error)

    @staticmethod
    def _raise_api_error(
        error: Exception,
    ) -> None:

        if isinstance(error, APIError):
            raise error

        if isinstance(
            error,
            (
                RevocationValidationError,
                TeamAccessValidationError,
            ),
        ):
            raise APIError(
                "INVALID_REQUEST",
                "Invalid security operation request",
                400,
            ) from None

        if isinstance(
            error,
            (
                CredentialNotFoundError,
                DeviceNotFoundError,
                IssuerKeyNotFoundError,
                TeamNotFoundError,
            ),
        ):
            raise APIError(
                "NOT_FOUND",
                "Security target not found",
                404,
            ) from None

        if isinstance(
            error,
            InvalidTeamTransitionError,
        ):
            raise APIError(
                "INVALID_TRANSITION",
                "Invalid team access transition",
                409,
            ) from None

        if isinstance(
            error,
            (
                CredentialRevocationError,
                DeviceRevocationError,
                IssuerKeyRevocationError,
                TeamAccessError,
            ),
        ):
            raise APIError(
                "SERVICE_UNAVAILABLE",
                "Security operation could not be completed",
                503,
            ) from None

        raise error
