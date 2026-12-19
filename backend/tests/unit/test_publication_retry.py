from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest

from backend.app.services.publication_retry import (
    PublicationRetryService,
)


@pytest.fixture
def context():

    db = MagicMock()

    service = PublicationRetryService(
        db,
        MagicMock(),
        MagicMock(),
    )

    service.jobs = MagicMock()
    service.audit_service = MagicMock()
    service.publication_service = MagicMock()

    jobs = [
        MagicMock(),
        MagicMock(),
        MagicMock(),
    ]

    service.jobs.get_due_jobs.return_value = jobs

    service.publication_service.stage_snapshot.return_value = SimpleNamespace(
        version=43
    )

    return SimpleNamespace(
        db=db,
        service=service,
        jobs=jobs,
        repository=service.jobs,
        publication=service.publication_service,
    )


def test_successful_retry(context):

    result = context.service.retry_revocation_jobs()

    assert result.processed_count == 3
    assert result.completed_count == 3
    assert result.pending_count == 0
    assert result.snapshot_version == 43

    context.db.commit.assert_called_once()
    context.db.rollback.assert_not_called()


def test_no_pending_jobs(context):

    context.repository.get_due_jobs.return_value = []

    result = context.service.retry_revocation_jobs()

    assert result.processed_count == 0
    assert result.completed_count == 0
    assert result.pending_count == 0
    assert result.snapshot_version is None

    context.publication.stage_snapshot.assert_not_called()
    context.db.commit.assert_called_once()


def test_single_snapshot_for_multiple_jobs(context):

    context.service.retry_revocation_jobs()

    context.publication.stage_snapshot.assert_called_once()

    assert context.repository.mark_completed.call_count == 3


def test_all_jobs_reference_same_version(context):

    context.service.retry_revocation_jobs()

    expected_calls = [call(job, snapshot_version=43) for job in context.jobs]

    assert context.repository.mark_completed.call_args_list == expected_calls


def test_publication_failure(context):

    context.publication.stage_snapshot.side_effect = RuntimeError("Signing unavailable")

    result = context.service.retry_revocation_jobs()

    assert result.processed_count == 3
    assert result.completed_count == 0
    assert result.pending_count == 3
    assert result.snapshot_version is None

    context.repository.mark_completed.assert_not_called()

    assert context.repository.schedule_retry.call_count == 3

    context.db.commit.assert_called_once()


def test_retry_error_code(context):

    context.publication.stage_snapshot.side_effect = RuntimeError(
        "Internal signing failure"
    )

    context.service.retry_revocation_jobs()

    expected_calls = [
        call(job, error_code="PUBLICATION_FAILED") for job in context.jobs
    ]

    assert context.repository.schedule_retry.call_args_list == expected_calls


def test_job_completion_failure(context):

    context.repository.mark_completed.side_effect = RuntimeError(
        "Job completion failed"
    )

    result = context.service.retry_revocation_jobs()

    assert result.completed_count == 0
    assert result.pending_count == 3
    assert result.snapshot_version is None

    assert context.repository.schedule_retry.call_count == 3


def test_retry_scheduling_failure(context):

    context.publication.stage_snapshot.side_effect = RuntimeError("Publication failed")

    context.repository.schedule_retry.side_effect = RuntimeError("Database unavailable")

    with pytest.raises(RuntimeError):
        context.service.retry_revocation_jobs()

    context.db.rollback.assert_called_once()
    context.db.commit.assert_not_called()


def test_database_commit_failure(context):

    context.db.commit.side_effect = RuntimeError("Commit failed")

    with pytest.raises(RuntimeError):
        context.service.retry_revocation_jobs()

    context.db.rollback.assert_called_once()


def test_job_query_failure(context):

    context.repository.get_due_jobs.side_effect = RuntimeError("Query failed")

    with pytest.raises(RuntimeError):
        context.service.retry_revocation_jobs()

    context.db.rollback.assert_called_once()

    context.publication.stage_snapshot.assert_not_called()


def test_lock_acquisition_failure(context):

    context.publication.acquire_publication_locks.side_effect = RuntimeError(
        "Lock unavailable"
    )

    with pytest.raises(RuntimeError):
        context.service.retry_revocation_jobs()

    context.repository.get_due_jobs.assert_not_called()
    context.db.rollback.assert_called_once()


def test_lock_order(context):

    events = []

    context.publication.acquire_publication_locks.side_effect = lambda: events.append(
        "lock"
    )

    def get_jobs(**kwargs):
        events.append("query")
        return context.jobs

    context.repository.get_due_jobs.side_effect = get_jobs

    def publish():
        events.append("publish")
        return SimpleNamespace(version=43)

    context.publication.stage_snapshot.side_effect = publish

    context.repository.mark_completed.side_effect = (
        lambda *args, **kwargs: events.append("complete")
    )

    context.db.commit.side_effect = lambda: events.append("commit")

    context.service.retry_revocation_jobs()

    assert events == [
        "lock",
        "query",
        "publish",
        "complete",
        "complete",
        "complete",
        "commit",
    ]


def test_custom_batch_limit(context):

    context.service.retry_revocation_jobs(limit=25)

    context.repository.get_due_jobs.assert_called_once_with(
        snapshot_type="revocation",
        limit=25,
    )


def test_nested_transaction_used(context):

    context.service.retry_revocation_jobs()

    context.db.begin_nested.assert_called_once()

    nested = context.db.begin_nested.return_value

    nested.__enter__.assert_called_once()
    nested.__exit__.assert_called_once()


def test_success_does_not_schedule_retry(context):

    context.service.retry_revocation_jobs()

    context.repository.schedule_retry.assert_not_called()
