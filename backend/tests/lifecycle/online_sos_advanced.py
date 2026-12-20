import os
import runpy
import subprocess
import sys

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import event, text

from app.main import app
from app.db.session import SessionLocal
from app.models.sos import IncidentEvent
from app.api.v1 import sos as sos_router
from app.core import rate_limit
from app.core.rate_limit import RateLimiter
from app.services.sos_intake import (
    verify_sos_created_event,
    store_sos_created_event,
)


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


@pytest.fixture(autouse=True)
def isolated_test(monkeypatch):
    with SessionLocal() as db:
        assert db.scalar(
            text("SELECT current_database()")
        ) == "rescuelink_test"

    original = sos_router.intake_limiter

    assert original.limit == 30
    assert original.window_seconds == 60

    monkeypatch.setattr(
        sos_router,
        "intake_limiter",
        RateLimiter(limit=30, window_seconds=60),
    )


def submit(client, token):
    return client.post(
        ENDPOINT,
        json={"event_jws": token},
    )


def counts(event_id):
    with SessionLocal() as db:
        incident_count = db.scalar(
            text("""
                SELECT COUNT(*)
                FROM sos_incidents
                WHERE sos_id = :id
            """),
            {"id": event_id},
        )

        event_count = db.scalar(
            text("""
                SELECT COUNT(*)
                FROM incident_events
                WHERE sos_id = :id
            """),
            {"id": event_id},
        )

        return incident_count, event_count


def stored_token(event_id):
    with SessionLocal() as db:
        return db.scalar(
            text("""
                SELECT event_jws
                FROM incident_events
                WHERE event_id = :id
            """),
            {"id": event_id},
        )


def parallel_submit(tokens):
    barrier = Barrier(len(tokens))

    def worker(token):
        with TestClient(app) as client:
            barrier.wait(timeout=30)

            response = submit(client, token)

            return (
                response.status_code,
                response.json(),
                token,
            )

    with ThreadPoolExecutor(
        max_workers=len(tokens)
    ) as executor:
        futures = [
            executor.submit(worker, token)
            for token in tokens
        ]

        return [
            future.result(timeout=60)
            for future in futures
        ]


def test_rate_limit_and_window_recovery(monkeypatch):
    clock = [1000.0]

    monkeypatch.setattr(
        rate_limit,
        "monotonic",
        lambda: clock[0],
    )

    key, payload = make_event()
    token = sign_event(key, payload)

    with TestClient(app) as client:
        first = submit(client, token)
        assert first.status_code == 201

        for _ in range(29):
            response = submit(client, token)
            assert response.status_code == 200

        blocked = submit(client, token)

        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "RATE_LIMITED"

        clock[0] += 59

        assert submit(client, token).status_code == 429

        clock[0] += 2

        recovered = submit(client, token)

        assert recovered.status_code == 200

    assert counts(payload["event_id"]) == (1, 1)


def test_invalid_requests_count_toward_limit():
    with TestClient(app) as client:
        for _ in range(30):
            response = submit(client, "invalid-jws")

            assert response.status_code == 400
            assert (
                response.json()["error"]["code"]
                == "INVALID_SOS_EVENT"
            )

        blocked = submit(client, "invalid-jws")

        assert blocked.status_code == 429


def test_concurrent_exact_duplicate():
    key, payload = make_event(True)
    token = sign_event(key, payload)

    results = parallel_submit([token] * 8)

    statuses = sorted(
        result[0] for result in results
    )

    assert statuses == [200] * 7 + [201]

    received_times = {
        result[1]["received_at_ms"]
        for result in results
    }

    assert len(received_times) == 1
    assert counts(payload["event_id"]) == (1, 1)

    assert stored_token(
        payload["event_id"]
    ) == token


def test_concurrent_conflicting_content():
    key, payload = make_event()

    first_token = sign_event(key, payload)

    payload["data"]["language"] = "en"

    second_token = sign_event(key, payload)

    results = parallel_submit(
        [first_token, second_token]
    )

    assert sorted(
        result[0] for result in results
    ) == [201, 409]

    winner = next(
        result[2]
        for result in results
        if result[0] == 201
    )

    conflict = next(
        result[1]
        for result in results
        if result[0] == 409
    )

    assert conflict["error"]["code"] == "EVENT_ID_CONFLICT"

    assert counts(payload["event_id"]) == (1, 1)

    assert stored_token(
        payload["event_id"]
    ) == winner


def test_concurrent_distinct_incidents():
    generated = [
        make_event(index % 2 == 0)
        for index in range(8)
    ]

    tokens = [
        sign_event(key, payload)
        for key, payload in generated
    ]

    results = parallel_submit(tokens)

    assert all(
        result[0] == 201
        for result in results
    )

    for _, payload in generated:
        assert counts(
            payload["event_id"]
        ) == (1, 1)


def test_child_insert_failure_rolls_back_parent():
    key, payload = make_event(True)
    token = sign_event(key, payload)

    verified = verify_sos_created_event(token)

    observed_parent = []

    def fail_child_insert(mapper, connection, target):
        if target.event_id != payload["event_id"]:
            return

        parent_count = connection.scalar(
            text("""
                SELECT COUNT(*)
                FROM sos_incidents
                WHERE sos_id = :id
            """),
            {"id": payload["event_id"]},
        )

        observed_parent.append(parent_count)

        raise RuntimeError(
            "Injected incident event insert failure"
        )

    event.listen(
        IncidentEvent,
        "before_insert",
        fail_child_insert,
    )

    try:
        with SessionLocal() as db:
            with pytest.raises(
                RuntimeError,
                match="Injected incident event insert failure",
            ):
                store_sos_created_event(
                    db,
                    event=verified,
                    event_jws=token,
                )

            assert db.scalar(
                text("SELECT 1")
            ) == 1

    finally:
        event.remove(
            IncidentEvent,
            "before_insert",
            fail_child_insert,
        )

    assert observed_parent == [1]

    assert counts(payload["event_id"]) == (0, 0)

    with TestClient(app) as client:
        recovered = submit(client, token)

        assert recovered.status_code == 201

    assert counts(payload["event_id"]) == (1, 1)


def test_committed_sos_survives_process_restart():
    key, payload = make_event()
    token = sign_event(key, payload)

    worker_code = """
import sys

from fastapi.testclient import TestClient
from app.main import app

token = sys.stdin.read().strip()
expected_status = int(sys.argv[1])

with TestClient(app) as client:
    response = client.post(
        "/api/v1/sos/incidents",
        json={"event_jws": token},
    )

    assert response.status_code == expected_status, response.text
    print(response.json()["received_at_ms"])
"""

    def run_process(expected_status):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                worker_code,
                str(expected_status),
            ],
            input=token,
            capture_output=True,
            text=True,
            timeout=60,
        )

        assert result.returncode == 0, result.stderr

        return result.stdout.strip().splitlines()[-1]

    first_received = run_process(201)

    assert counts(payload["event_id"]) == (1, 1)

    second_received = run_process(200)

    assert first_received == second_received

    assert counts(payload["event_id"]) == (1, 1)

    assert stored_token(
        payload["event_id"]
    ) == token
