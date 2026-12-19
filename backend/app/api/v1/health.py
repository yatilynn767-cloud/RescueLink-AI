from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.db.session import get_db

router = APIRouter(tags=["Health"])

@router.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "rescuelink-backend",
    }

@router.get("/health/db")
def database_health(
    db: Annotated[Session, Depends(get_db)],
):
    try:
        db.execute(text("SELECT 1")).scalar_one()

        db.execute(
            text("SELECT PostGIS_Version()")
        ).scalar_one()

        return {
            "status": "ok",
            "database": "connected",
            "postgis": "available",
        }

    except SQLAlchemyError:
        raise APIError(
            code="DATABASE_UNAVAILABLE",
            message="Database health check failed.",
            status_code=503,
        ) from None