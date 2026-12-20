from app.core.workflow_guard import require_development_workflow

from fastapi import APIRouter, Depends, Request

from app.api.dependencies import Database

from app.core.rate_limit import (
    RateLimiter,
    client_key,
)

from app.schemas.applications import (
    TeamApplicationRequest,
    TeamApplicationResponse,
)

from app.services.applications import (
    submit_application,
)


router = APIRouter(
    tags=["Team Applications"],
)


application_limiter = RateLimiter(
    limit=5,
    window_seconds=60,
)


def limit_application_submission(
    request: Request,
) -> None:

    application_limiter.check(
        client_key(request)
    )


@router.post(
    "/team-applications",
    response_model=TeamApplicationResponse,
    status_code=201,
    dependencies=[
        Depends(require_development_workflow),
        Depends(limit_application_submission)
    ],
)
def create_team_application(
    request: TeamApplicationRequest,
    db: Database,
):

    return submit_application(
        db,
        request,
    )
