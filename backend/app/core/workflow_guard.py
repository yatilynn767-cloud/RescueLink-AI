from app.core.config import get_settings
from app.core.errors import APIError


def require_development_workflow() -> None:
    if get_settings().app_env not in ("development", "testing"):
        raise APIError(
            "WORKFLOW_UNAVAILABLE",
            "This workflow is not enabled in production",
            503,
        )
