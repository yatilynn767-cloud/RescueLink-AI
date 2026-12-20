import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app.core.config import Settings
from app.core.rate_limit import RateLimiter
from app.main import app

@pytest.mark.parametrize("field", ["auth_access_token_minutes", "auth_refresh_token_days"])
def test_invalid_token_lifetime(field):
    with pytest.raises(ValidationError):
        Settings(database_password="test-only", **{field: 0})

@pytest.mark.parametrize("args", [(0, 60, 10), (1, 0, 10), (1, 60, 0)])
def test_invalid_rate_limiter(args):
    with pytest.raises(ValueError):
        RateLimiter(*args)

def test_api_security_headers():
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
