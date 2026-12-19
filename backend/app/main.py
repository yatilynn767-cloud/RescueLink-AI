from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import APIError, api_error_handler, validation_error_handler

settings = get_settings()

if settings.app_env == "production":
    from app.core.security import get_auth_secret
    get_auth_secret()
    if not settings.database_password.get_secret_value():
        raise RuntimeError("Database password must not be empty")

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Backend services for RescueLink-AI",
    debug=False,
    docs_url="/docs" if settings.app_env != "production" else None,
    redoc_url="/redoc" if settings.app_env != "production" else None,
    openapi_url=(
        "/openapi.json"
        if settings.app_env != "production"
        else None
    ),
)

app.add_exception_handler(APIError, api_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)

app.include_router(api_router)

@app.get("/")
def root():
    return {
        "service": settings.app_name,
        "version": "0.1.0",
        "status": "running",
    }


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path.startswith("/api/v1/"):
        response.headers["Cache-Control"] = "no-store"
    return response
