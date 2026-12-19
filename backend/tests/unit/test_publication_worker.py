from threading import Event
from unittest.mock import MagicMock

import pytest

from backend.app.services import (
    publication_worker as module,
)

from backend.app.services.publication_worker import (
    PublicationWorker,
)

from backend.app.services.publication_retry import (
    PublicationRetryResult,
)


@pytest.fixture
def context(monkeypatch):

    db = MagicMock()

    session_factory = MagicMock(
        return_value=db,
    )

    retry_service = MagicMock()

    result = PublicationRetryResult(
        processed_count=3,
        completed_count=3,
        pending_count=0,
        snapshot_version=43,
    )

    retry_service.retry_revocation_jobs.return_value = result

    service_factory = MagicMock(
        return_value=retry_service,
    )

    monkeypatch.setattr(
        module,
        "PublicationRetryService",
        service_factory,
    )

    worker = PublicationWorker(
        session_factory=session_factory,
        trusted_root=MagicMock(),
        key_provider=MagicMock(),
    )

    yield {
        "db": db,
        "session_factory": session_factory,
        "retry_service": retry_service,
        "service_factory": service_factory,
        "worker": worker,
        "result": result,
    }

    assert worker.stop(timeout_seconds=5)


def test_run_once(context):

    result = context["worker"].run_once()

    assert result == context["result"]

    context["session_factory"].assert_called_once()

    context["retry_service"].retry_revocation_jobs.assert_called_once_with(
        limit=100,
    )


def test_database_session_closed(context):

    context["worker"].run_once()

    context["db"].close.assert_called_once()


def test_worker_does_not_commit(context):

    context["worker"].run_once()

    context["db"].commit.assert_not_called()


def test_database_rollback_on_failure(context):

    context["retry_service"].retry_revocation_jobs.side_effect = RuntimeError(
        "Database failure"
    )

    with pytest.raises(RuntimeError):

        context["worker"].run_once()

    context["db"].rollback.assert_called_once()

    context["db"].close.assert_called_once()


def test_session_factory_failure(context):

    context["session_factory"].side_effect = RuntimeError("Session unavailable")

    with pytest.raises(RuntimeError):

        context["worker"].run_once()

    context["service_factory"].assert_not_called()


def test_pending_jobs(context):

    context["retry_service"].retry_revocation_jobs.return_value = (
        PublicationRetryResult(
            processed_count=3,
            completed_count=0,
            pending_count=3,
            snapshot_version=None,
        )
    )

    result = context["worker"].run_once()

    assert result.pending_count == 3

    assert result.completed_count == 0


def test_no_pending_jobs(context):

    context["retry_service"].retry_revocation_jobs.return_value = (
        PublicationRetryResult(
            processed_count=0,
            completed_count=0,
            pending_count=0,
            snapshot_version=None,
        )
    )

    result = context["worker"].run_once()

    assert result.processed_count == 0


def test_custom_batch_limit(context):

    worker = PublicationWorker(
        session_factory=context["session_factory"],
        trusted_root=MagicMock(),
        key_provider=MagicMock(),
        batch_limit=50,
    )

    worker.run_once()

    context["retry_service"].retry_revocation_jobs.assert_called_once_with(
        limit=50,
    )


@pytest.mark.parametrize(
    "interval",
    [
        0,
        -1,
        True,
        None,
        "30",
        float("nan"),
        float("inf"),
        3601,
    ],
)
def test_invalid_poll_interval(interval):

    with pytest.raises(ValueError):

        PublicationWorker(
            session_factory=MagicMock(),
            trusted_root=MagicMock(),
            key_provider=MagicMock(),
            poll_interval_seconds=interval,
        )


@pytest.mark.parametrize(
    "limit",
    [
        0,
        -1,
        True,
        None,
        "100",
        1001,
    ],
)
def test_invalid_batch_limit(limit):

    with pytest.raises(ValueError):

        PublicationWorker(
            session_factory=MagicMock(),
            trusted_root=MagicMock(),
            key_provider=MagicMock(),
            batch_limit=limit,
        )


def test_initial_worker_status(context):

    assert context["worker"].is_running is False


def test_start_and_stop_worker(context):

    worker = context["worker"]

    executed = Event()

    def run_once():

        executed.set()

        return context["result"]

    worker.run_once = MagicMock(
        side_effect=run_once,
    )

    assert worker.start() is True

    assert executed.wait(timeout=5)

    assert worker.is_running is True

    assert worker.stop(timeout_seconds=5) is True

    assert worker.is_running is False


def test_duplicate_worker_start(context):

    worker = context["worker"]

    worker.run_once = MagicMock(
        return_value=context["result"],
    )

    assert worker.start() is True

    assert worker.start() is False


def test_stop_before_start(context):

    assert context["worker"].stop() is True


def test_restart_worker(context):

    worker = context["worker"]

    worker.run_once = MagicMock(
        return_value=context["result"],
    )

    assert worker.start() is True

    assert worker.stop(timeout_seconds=5) is True

    assert worker.start() is True

    assert worker.stop(timeout_seconds=5) is True


def test_worker_survives_cycle_failure(context):

    worker = context["worker"]

    worker.poll_interval_seconds = 1

    recovered = Event()

    attempts = 0

    def run_once():

        nonlocal attempts

        attempts += 1

        if attempts == 1:

            raise RuntimeError("Temporary failure")

        recovered.set()

        return context["result"]

    worker.run_once = MagicMock(
        side_effect=run_once,
    )

    worker.start()

    assert recovered.wait(timeout=5)

    assert attempts >= 2

    assert worker.is_running is True


def test_shutdown_timeout(context):

    worker = context["worker"]

    entered = Event()

    release = Event()

    def run_once():

        entered.set()

        release.wait(timeout=5)

        return context["result"]

    worker.run_once = MagicMock(
        side_effect=run_once,
    )

    worker.start()

    try:

        assert entered.wait(timeout=5)

        assert worker.stop(timeout_seconds=0) is False

    finally:

        release.set()

        assert worker.stop(timeout_seconds=5) is True


@pytest.mark.parametrize(
    "timeout",
    [
        -1,
        True,
        None,
        "30",
        float("nan"),
        float("inf"),
    ],
)
def test_invalid_shutdown_timeout(
    context,
    timeout,
):

    with pytest.raises(ValueError):

        context["worker"].stop(timeout_seconds=timeout)
