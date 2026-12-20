from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, Depends

from app.api.dependencies import (
    Database,
    MemberPrincipal,
    get_current_member,
)
from app.core.errors import APIError
from app.crypto.key_provider import KeyStorageError
from app.services.authorization import (
    require_team_membership,
)

from app.crypto.provider_factory import (
    create_ephemeral_key_provider,
)
from app.schemas.enrollment_request import (
    EnrollmentValidationError,
)
from app.services.enrollment_database import (
    EnrollmentDatabaseService,
    EnrollmentNotFoundError,
    DeviceEligibilityError,
    EnrollmentStateError,
)
from app.services.enrollment_verification import (
    ChallengeBindingError,
    ChallengeExpiredError,
    InvalidProofError,
)
from app.services.enrollment_replay import (
    ChallengeConsumedError,
)

router = APIRouter(
    prefix="/team/device-enrollments",
    tags=["Device Enrollment"],
)


key_provider = create_ephemeral_key_provider()


CurrentMember = Annotated[
    MemberPrincipal,
    Depends(get_current_member),
]


def get_enrollment_service(
    db: Database,
) -> EnrollmentDatabaseService:

    return EnrollmentDatabaseService(
        db=db,
        key_provider=key_provider,
    )


EnrollmentService = Annotated[
    EnrollmentDatabaseService,
    Depends(get_enrollment_service),
]


def map_enrollment_error(
    exc: Exception,
) -> APIError:

    if isinstance(exc, KeyStorageError):
        return APIError(
            "INTERNAL_ERROR",
            "Enrollment operation failed",
            500,
        )

    if isinstance(exc, ChallengeExpiredError):
        return APIError(
            "CHALLENGE_EXPIRED",
            "Enrollment challenge has expired",
            410,
        )

    if isinstance(exc, EnrollmentNotFoundError):
        return APIError(
            "NOT_FOUND",
            "Enrollment resource not found",
            404,
        )

    if isinstance(exc, ChallengeBindingError):
        return APIError(
            "FORBIDDEN",
            "Enrollment access denied",
            403,
        )

    if isinstance(exc, DeviceEligibilityError):
        return APIError(
            "FORBIDDEN",
            "Device is not eligible",
            403,
        )

    if isinstance(exc, ChallengeConsumedError):
        return APIError(
            "IDEMPOTENCY_CONFLICT",
            "Challenge has already been consumed",
            409,
        )

    if isinstance(
        exc,
        (
            EnrollmentValidationError,
            InvalidProofError,
            ValueError,
            TypeError,
        ),
    ):
        return APIError(
            "INVALID_REQUEST",
            "Invalid enrollment request or proof",
            400,
        )

    return APIError(
        "INTERNAL_ERROR",
        "Enrollment operation failed",
        500,
    )


@router.post("/challenges", status_code=201)
def create_challenge(
    db: Database,
    member: CurrentMember,
    service: EnrollmentService,
    payload: Annotated[dict, Body()],
) -> dict:

    require_team_membership(
        db,
        member.member_id,
        member.team_id,
    )

    try:
        return service.create_challenge(
            authenticated_member_id=member.member_id,
            authorized_team_id=member.team_id,
            payload=payload,
        )

    except (
        KeyStorageError,
        EnrollmentValidationError,
        ChallengeBindingError,
        DeviceEligibilityError,
        ValueError,
        TypeError,
    ) as exc:
        raise map_enrollment_error(exc) from None


@router.post("/{challenge_id}/complete", status_code=202)
def complete_challenge(
    challenge_id: UUID,
    db: Database,
    member: CurrentMember,
    service: EnrollmentService,
    payload: Annotated[dict, Body()],
) -> dict:

    require_team_membership(
        db,
        member.member_id,
        member.team_id,
    )

    try:
        return service.complete_challenge(
            challenge_id=challenge_id,
            authenticated_member_id=member.member_id,
            authorized_team_id=member.team_id,
            payload=payload,
        )

    except EnrollmentStateError:
        raise APIError(
            "INTERNAL_ERROR",
            "Enrollment state unavailable",
            500,
        ) from None

    except (
        KeyStorageError,
        EnrollmentNotFoundError,
        ChallengeBindingError,
        ChallengeExpiredError,
        InvalidProofError,
        ChallengeConsumedError,
        DeviceEligibilityError,
        ValueError,
        TypeError,
    ) as exc:
        raise map_enrollment_error(exc) from None


@router.get("/{enrollment_id}")
def get_enrollment(
    enrollment_id: UUID,
    db: Database,
    member: CurrentMember,
    service: EnrollmentService,
) -> dict:

    require_team_membership(
        db,
        member.member_id,
        member.team_id,
    )

    try:
        return service.get_enrollment_status(
            enrollment_id=enrollment_id,
            authenticated_member_id=member.member_id,
            authorized_team_id=member.team_id,
        )

    except EnrollmentNotFoundError as exc:
        raise map_enrollment_error(exc) from None

    except EnrollmentStateError:
        raise APIError(
            "INTERNAL_ERROR",
            "Enrollment state unavailable",
            500,
        ) from None
