from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_database_health():
    response = client.get("/api/v1/health/db")
    assert response.status_code == 200
    assert response.json()["database"] == "connected"
    assert response.json()["postgis"] == "available"