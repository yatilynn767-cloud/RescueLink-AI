from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import APIError, api_error_handler, validation_error_handler

settings = get_settings()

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
