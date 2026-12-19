
from threading import Event
from types import SimpleNamespace

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi.testclient import TestClient

from app.main import app
from app.crypto.encoding import b64url_encode
from app.services.publication_worker import PublicationWorker


def configure_test_root(monkeypatch):
    private_key = Ed25519PrivateKey.generate()

    monkeypatch.setenv(
        "RESCUELINK_ROOT_KID",
        "runtime-test-root",
    )

    monkeypatch.setenv(
        "RESCUELINK_ROOT_PUBLIC_KEY",
        b64url_encode(
            private_key.public_key().public_bytes_raw()
        ),
    )


def test_worker_disabled(monkeypatch):
    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "0",
    )

    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        assert app.state.publication_worker is None


def test_invalid_worker_configuration(monkeypatch):
    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "invalid",
    )

    with pytest.raises(
        RuntimeError,
        match="Invalid publication worker configuration",
    ):
        with TestClient(app):
            pass


def test_worker_missing_root_fails_startup(monkeypatch):
    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "1",
    )

    monkeypatch.delenv(
        "RESCUELINK_ROOT_KID",
        raising=False,
    )

    monkeypatch.delenv(
        "RESCUELINK_ROOT_PUBLIC_KEY",
        raising=False,
    )

    with pytest.raises(ValueError):
        with TestClient(app):
            pass


def test_worker_automatic_start_and_shutdown(monkeypatch):
    configure_test_root(monkeypatch)

    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "1",
    )

    retry_called = Event()
    refresh_called = Event()
    directory_called = Event()

    def retry(self):
        retry_called.set()
        return SimpleNamespace(processed_count=0)

    def refresh(self):
        refresh_called.set()

    def refresh_directory(self):
        directory_called.set()

    monkeypatch.setattr(
        PublicationWorker,
        "run_once",
        retry,
    )

    monkeypatch.setattr(
        PublicationWorker,
        "refresh_once",
        refresh,
    )

    monkeypatch.setattr(
        PublicationWorker,
        "refresh_directory_once",
        refresh_directory,
    )

    with TestClient(app) as client:
        worker = app.state.publication_worker

        assert worker is not None
        assert worker.is_running

        assert retry_called.wait(5)
        assert refresh_called.wait(5)
        assert directory_called.wait(5)

        assert client.get("/").status_code == 200

    assert not worker.is_running
    assert app.state.publication_worker is None


def test_worker_survives_runtime_failure(monkeypatch):
    configure_test_root(monkeypatch)

    monkeypatch.setenv(
        "RESCUELINK_PUBLICATION_WORKER_ENABLED",
        "1",
    )

    failure_observed = Event()
    directory_called = Event()

    def failed_retry(self):
        failure_observed.set()
        raise RuntimeError("Simulated publication failure")

    def refresh_directory(self):
        directory_called.set()

    monkeypatch.setattr(
        PublicationWorker,
        "run_once",
        failed_retry,
    )

    monkeypatch.setattr(
        PublicationWorker,
        "refresh_directory_once",
        refresh_directory,
    )

    with TestClient(app) as client:
        worker = app.state.publication_worker

        assert failure_observed.wait(5)
        assert directory_called.wait(5)

        assert worker.is_running
        assert client.get("/").status_code == 200

    assert not worker.is_running
    assert app.state.publication_worker is None

