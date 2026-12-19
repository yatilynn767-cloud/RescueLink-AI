from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Body,
    Depends,
    Header,
)

from app.api.dependencies import (
    Database,
    AdminPrincipal,
    get_current_admin,
)

from backend.app.crypto.signing_context import (
    signing_key_provider,
)

from backend.app.services.enrollment_decision import (
    EnrollmentDecisionService,
)

router = APIRouter(
    prefix="/admin/device-enrollments",
    tags=["Admin Device Enrollment"],
)


CurrentAdmin = Annotated[
    AdminPrincipal,
    Depends(get_current_admin),
]


def get_decision_service(
    db: Database,
) -> EnrollmentDecisionService:

    return EnrollmentDecisionService(
        db=db,
        key_provider=signing_key_provider,
    )


DecisionService = Annotated[
    EnrollmentDecisionService,
    Depends(get_decision_service),
]


@router.post("/{enrollment_id}/decision")
def decide_enrollment(
    enrollment_id: UUID,
    admin: CurrentAdmin,
    service: DecisionService,
    idempotency_key: Annotated[
        UUID,
        Header(alias="Idempotency-Key"),
    ],
    payload: Annotated[dict, Body()],
) -> dict:

    return service.decide(
        admin=admin,
        enrollment_id=enrollment_id,
        idempotency_key=idempotency_key,
        payload=payload,
    )
