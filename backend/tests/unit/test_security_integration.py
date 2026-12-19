from unittest.mock import MagicMock

import pytest

from fastapi.testclient import TestClient

from app.main import app

from app.api.v1.offline_security import (
    get_snapshot_reader,
)

from app.services.offline_snapshot_reader import (
    OfflineSnapshot,
    OfflineSnapshotError,
)

from app.core.errors import APIError


SNAPSHOT_ENDPOINTS = [
    (
        "/api/v1/offline/trust",
        "trust_bundle_jws",
    ),
    (
        "/api/v1/offline/revocations",
        "revocation_snapshot_jws",
    ),
    (
        "/api/v1/offline/team-directory",
        "directory_jws",
    ),
]


@pytest.fixture
def client(monkeypatch):

    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "0",
    )

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(
            get_snapshot_reader,
            None,
        )


@pytest.mark.parametrize(
    "path,field",
    SNAPSHOT_ENDPOINTS,
)
def test_snapshot_cache_policy(
    client,
    path,
    field,
):

    reader = MagicMock()

    reader.read.return_value = OfflineSnapshot(
        field=field,
        token="abc.def.ghi",
        etag='"test-hash"',
        version=42,
    )

    app.dependency_overrides[
        get_snapshot_reader
    ] = lambda: reader

    response = client.get(path)

    assert response.status_code == 200

    assert response.json()[field] == "abc.def.ghi"

    assert (
        response.headers["cache-control"]
        == "no-cache, must-revalidate"
    )

    assert (
        response.headers["etag"]
        == '"test-hash"'
    )

    assert (
        response.headers["x-content-type-options"]
        == "nosniff"
    )


@pytest.mark.parametrize(
    "path,field",
    SNAPSHOT_ENDPOINTS,
)
def test_snapshot_revalidation(
    client,
    path,
    field,
):

    reader = MagicMock()

    reader.read.return_value = OfflineSnapshot(
        field=field,
        token="abc.def.ghi",
        etag='"test-hash"',
        version=42,
    )

    app.dependency_overrides[
        get_snapshot_reader
    ] = lambda: reader

    response = client.get(
        path,
        headers={
            "If-None-Match": '"test-hash"',
        },
    )

    assert response.status_code == 304
    assert response.content == b""

    assert (
        response.headers["cache-control"]
        == "no-cache, must-revalidate"
    )

    assert (
        response.headers["etag"]
        == '"test-hash"'
    )


@pytest.mark.parametrize(
    "path,field",
    SNAPSHOT_ENDPOINTS,
)
def test_invalid_snapshot_returns_503(
    client,
    path,
    field,
):

    reader = MagicMock()

    reader.read.side_effect = OfflineSnapshotError(
        "Expired snapshot"
    )

    app.dependency_overrides[
        get_snapshot_reader
    ] = lambda: reader

    response = client.get(
        path,
        headers={
            "If-None-Match": '"test-hash"',
        },
    )

    assert response.status_code == 503

    assert (
        response.json()["error"]["code"]
        == "SNAPSHOT_UNAVAILABLE"
    )

    assert (
        response.headers["cache-control"]
        == "no-store"
    )


def test_missing_trust_returns_503(client):

    def unavailable():
        raise APIError(
            code="TRUST_UNAVAILABLE",
            message="Trusted root is unavailable",
            status_code=503,
        )

    app.dependency_overrides[
        get_snapshot_reader
    ] = unavailable

    response = client.get(
        "/api/v1/offline/trust"
    )

    assert response.status_code == 503

    assert (
        response.json()["error"]["code"]
        == "TRUST_UNAVAILABLE"
    )

    assert (
        response.headers["cache-control"]
        == "no-store"
    )


def test_authentication_error_no_store(client):

    response = client.get(
        "/api/v1/auth/admin/me"
    )

    assert response.status_code == 401

    assert (
        response.headers["cache-control"]
        == "no-store"
    )


def test_health_response_no_store(client):

    response = client.get(
        "/api/v1/health"
    )

    assert response.status_code == 200

    assert (
        response.headers["cache-control"]
        == "no-store"
    )


def test_publication_worker_disabled(client):

    assert app.state.publication_worker is None