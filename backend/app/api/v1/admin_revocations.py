from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
)
from backend.app.crypto.root_configuration import (
    RootConfigurationError,
    load_trusted_root,
)

from app.api.dependencies import (
    AdminPrincipal,
    Database,
    get_current_admin,
)

from app.core.errors import APIError

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_context import (
    signing_key_provider,
)

from backend.app.schemas.revocation_request import (
    RevocationValidationError,
    validate_revocation_request,
)

from backend.app.schemas.team_access_request import (
    TeamAccessValidationError,
    validate_team_access_request,
)

from backend.app.services.admin_revocation_handler import (
    AdminRevocationHandler,
)

router = APIRouter(
    prefix="/admin",
    tags=["Administrator Revocations"],
)


CurrentAdmin = Annotated[
    AdminPrincipal,
    Depends(get_current_admin),
]


IdempotencyKey = Annotated[
    UUID,
    Header(alias="Idempotency-Key"),
]


def get_trusted_root() -> TrustedRoot:
    try:
        return load_trusted_root()
    except RootConfigurationError as error:
        raise APIError(
            "SERVICE_UNAVAILABLE",
            "Trusted root configuration unavailable",
            503,
        ) from error


RootDependency = Annotated[
    TrustedRoot,
    Depends(get_trusted_root),
]


def get_revocation_handler(
    db: Database,
    trusted_root: RootDependency,
) -> AdminRevocationHandler:

    return AdminRevocationHandler(
        db,
        trusted_root,
        signing_key_provider,
    )


RevocationHandler = Annotated[
    AdminRevocationHandler,
    Depends(get_revocation_handler),
]


@router.post("/revocations")
def create_revocation(
    payload: dict,
    admin: CurrentAdmin,
    idempotency_key: IdempotencyKey,
    handler: RevocationHandler,
):

    try:

        validate_revocation_request(payload)

    except RevocationValidationError:

        raise APIError(
            "INVALID_REQUEST",
            "Invalid revocation request",
            400,
        ) from None

    return handler.revoke(
        admin=admin,
        idempotency_key=idempotency_key,
        payload=payload,
    )


@router.post("/teams/{team_id}/access")
def change_team_access(
    team_id: UUID,
    payload: dict,
    admin: CurrentAdmin,
    idempotency_key: IdempotencyKey,
    handler: RevocationHandler,
):

    try:

        validate_team_access_request(payload)

    except TeamAccessValidationError:

        raise APIError(
            "INVALID_REQUEST",
            "Invalid team access request",
            400,
        ) from None

    return handler.change_team_access(
        admin=admin,
        team_id=team_id,
        idempotency_key=idempotency_key,
        payload=payload,
    )
