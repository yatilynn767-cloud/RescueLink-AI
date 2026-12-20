"""Public, signed direct online SOS intake."""

from fastapi import APIRouter, Depends, Request, Response

from app.api.dependencies import Database
from app.core.rate_limit import RateLimiter, client_key
from app.schemas.sos import SosEventSubmission, SosIntakeResponse
from app.services.sos_intake import (
    store_sos_created_event,
    verify_sos_created_event,
)


router = APIRouter(
    prefix="/sos",
    tags=["SOS Intake"],
)

intake_limiter = RateLimiter(
    limit=30,
    window_seconds=60,
)


def limit_sos_intake(request: Request) -> None:
    intake_limiter.check(client_key(request))


@router.post(
    "/incidents",
    response_model=SosIntakeResponse,
    status_code=201,
    dependencies=[Depends(limit_sos_intake)],
)
def create_sos_incident(
    submission: SosEventSubmission,
    response: Response,
    db: Database,
) -> SosIntakeResponse:
    event = verify_sos_created_event(submission.event_jws)
    result = store_sos_created_event(
        db,
        event=event,
        event_jws=submission.event_jws,
    )

    if result.result == "already_stored":
        response.status_code = 200

    return result
