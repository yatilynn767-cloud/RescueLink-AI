import os

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import (
    APIError,
    api_error_handler,
    validation_error_handler,
)
from app.db.session import SessionLocal
from app.services.publication_lifecycle import (
    publication_worker_lifecycle,
)


settings = get_settings()


PUBLIC_SNAPSHOT_PATHS = frozenset({
    "/api/v1/offline/trust",
    "/api/v1/offline/revocations",
    "/api/v1/offline/team-directory",
})


if settings.app_env == "production":
    from app.core.security import get_auth_secret

    get_auth_secret()

    if not settings.database_password.get_secret_value():
        raise RuntimeError(
            "Database password must not be empty"
        )

    raise RuntimeError(
        "Production deployment is disabled until "
        "persistent signing key management is implemented"
    )


@asynccontextmanager
async def lifespan(application: FastAPI):

    application.state.publication_worker = None

    worker_setting = os.environ.get(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "0",
    )

    if worker_setting not in {"0", "1"}:
        raise RuntimeError(
            "Invalid publication worker configuration"
        )

    if worker_setting == "0":
        yield
        return

    async with publication_worker_lifecycle(
        session_factory=SessionLocal,
    ) as worker:

        application.state.publication_worker = worker

        try:
            yield
        finally:
            application.state.publication_worker = None


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Backend services for RescueLink-AI",
    debug=False,
    lifespan=lifespan,
    docs_url=(
        "/docs"
        if settings.app_env != "production"
        else None
    ),
    redoc_url=(
        "/redoc"
        if settings.app_env != "production"
        else None
    ),
    openapi_url=(
        "/openapi.json"
        if settings.app_env != "production"
        else None
    ),
)


app.add_exception_handler(
    APIError,
    api_error_handler,
)

app.add_exception_handler(
    RequestValidationError,
    validation_error_handler,
)

app.include_router(api_router)


@app.get("/")
def root():
    return {
        "service": settings.app_name,
        "version": "0.1.0",
        "status": "running",
    }


@app.middleware("http")
async def security_headers(
    request: Request,
    call_next,
):

    response = await call_next(request)

    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"

    if request.url.path.startswith("/api/v1/"):

        is_public_snapshot = (
            request.method == "GET"
            and request.url.path in PUBLIC_SNAPSHOT_PATHS
            and response.status_code in {200, 304}
            and bool(response.headers.get("ETag"))
            and response.headers.get("Cache-Control")
            == "no-cache, must-revalidate"
        )

        if not is_public_snapshot:
            response.headers[
                "Cache-Control"
            ] = "no-store"

    return response