import hashlib
import os
import runpy
from pathlib import Path

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.main import app
from app.db.session import SessionLocal


pytestmark = pytest.mark.skipif(
    os.getenv("RESCUELINK_DOCKER_TEST") != "1"
    or os.getenv("APP_ENV") != "testing"
    or os.getenv("DATABASE_NAME") != "rescuelink_test",
    reason="Requires isolated PostgreSQL test database",
)


helpers = runpy.run_path(
    str(
        Path(__file__).resolve().parents[1]
        / "unit"
        / "test_sos_intake_security.py"
    )
)

make_event = helpers["make_event"]
sign_event = helpers["sign_event"]

ENDPOINT = "/api/v1/sos/incidents"


@pytest.fixture
def client():
    with SessionLocal() as db:
        assert db.scalar(
            text("SELECT current_database()")
        ) == "rescuelink_test"

    with TestClient(app) as test_client:
        yield test_client


def submit(client, token):
    return client.post(
        ENDPOINT,
        json={"event_jws": token},
    )


def read_records(event_id):
    with SessionLocal() as db:
        incidents = db.execute(
            text("""
                SELECT
                    sos_id,
                    origin_device_id,
                    input_type,
                    language,
                    assignment_status,
                    rescue_status,
                    reported_at_ms,
                    ST_X(location) AS longitude,
                    ST_Y(location) AS latitude,
                    ST_SRID(location) AS srid,
                    location_accuracy_m
                FROM sos_incidents
                WHERE sos_id = :event_id
            """),
            {"event_id": event_id},
        ).mappings().all()

        events = db.execute(
            text("""
                SELECT
                    event_id,
                    sos_id,
                    event_type,
                    actor_device_id,
                    event_jws,
                    event_hash
                FROM incident_events
                WHERE sos_id = :event_id
            """),
            {"event_id": event_id},
        ).mappings().all()

        return incidents, events


@pytest.mark.parametrize("with_location", [False, True])
def test_new_sos_storage(client, with_location):
    key, payload = make_event(with_location)

    token = sign_event(key, payload)

    response = submit(client, token)

    assert response.status_code == 201, response.text

    body = response.json()

    assert body["result"] == "stored"
    assert body["event_id"] == payload["event_id"]
    assert body["sos_id"] == payload["sos_id"]
    assert body["received_at_ms"] > 0
    assert body["delivery_status"] == "server_stored"
    assert body["assignment_status"] == "unassigned"
    assert body["rescue_status"] == "unconfirmed"

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 1
    assert len(events) == 1

    incident = incidents[0]
    event = events[0]

    assert incident["sos_id"] == payload["sos_id"]
    assert incident["origin_device_id"] == (
        payload["actor_device_id"]
    )
    assert incident["input_type"] == "one_touch"
    assert incident["language"] == "my"
    assert incident["assignment_status"] == "unassigned"
    assert incident["rescue_status"] == "unconfirmed"
    assert incident["reported_at_ms"] == (
        payload["reported_at_ms"]
    )

    assert event["event_jws"] == token
    assert event["event_type"] == "sos_created"
    assert event["actor_device_id"] == (
        payload["actor_device_id"]
    )
    assert event["event_hash"] == hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()

    if with_location:
        assert incident["longitude"] == pytest.approx(96.15)
        assert incident["latitude"] == pytest.approx(16.84)
        assert incident["srid"] == 4326
        assert incident["location_accuracy_m"] == 10.0
    else:
        assert incident["longitude"] is None
        assert incident["latitude"] is None
        assert incident["srid"] is None


def test_exact_retry(client):
    key, payload = make_event()
    token = sign_event(key, payload)

    first = submit(client, token)
    second = submit(client, token)

    assert first.status_code == 201, first.text
    assert second.status_code == 200, second.text

    assert second.json()["result"] == "already_stored"

    assert second.json()["received_at_ms"] == (
        first.json()["received_at_ms"]
    )

    assert second.json()["sos_id"] == (
        first.json()["sos_id"]
    )

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 1
    assert len(events) == 1


def test_conflicting_event_id(client):
    key, payload = make_event()

    original_token = sign_event(key, payload)

    first = submit(client, original_token)

    assert first.status_code == 201, first.text

    payload["data"]["language"] = "en"

    conflicting_token = sign_event(key, payload)

    second = submit(client, conflicting_token)

    assert second.status_code == 409, second.text

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 1
    assert len(events) == 1
    assert incidents[0]["language"] == "my"
    assert events[0]["event_jws"] == original_token


def test_invalid_signature_not_stored(client):
    _, payload = make_event()
    wrong_key, _ = make_event()

    token = sign_event(wrong_key, payload)

    response = submit(client, token)

    assert response.status_code == 400, response.text

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 0
    assert len(events) == 0


def test_invalid_coordinates_not_stored(client):
    key, payload = make_event(True)

    payload["data"]["location"]["latitude"] = 100

    response = submit(
        client,
        sign_event(key, payload),
    )

    assert response.status_code == 400, response.text

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 0
    assert len(events) == 0


def test_malformed_jws(client):
    response = submit(client, "invalid-jws")

    assert response.status_code == 400, response.text


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"event_jws": ""},
        {"event_jws": "x" * 65537},
        {"event_jws": "abc", "unexpected": True},
    ],
)
def test_invalid_request_body(client, body):
    response = client.post(
        ENDPOINT,
        json=body,
    )

    assert response.status_code == 422, response.text


def test_retry_after_client_restart(client):
    key, payload = make_event()
    token = sign_event(key, payload)

    first = submit(client, token)

    assert first.status_code == 201, first.text

    with TestClient(app) as restarted_client:
        second = submit(restarted_client, token)

    assert second.status_code == 200, second.text
    assert second.json()["result"] == "already_stored"

    incidents, events = read_records(
        payload["event_id"]
    )

    assert len(incidents) == 1
    assert len(events) == 1
