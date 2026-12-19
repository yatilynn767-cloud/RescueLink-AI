from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.services.idempotency import IdempotencyResult

from backend.app.services.idempotency_recovery import (
    IdempotencyRecoveryService,
    create_pending_record,
    pending_publication_body,
)


@pytest.fixture
def context():
    db = MagicMock()

    service = IdempotencyRecoveryService(db)

    service.jobs = MagicMock()
    service.snapshots = MagicMock()

    job_id = uuid4()

    mutation_result = {
        "revocation_id": str(uuid4()),
        "effective_at_ms": 1798761600000,
    }

    body = create_pending_record(
        job_id=job_id,
        mutation_result=mutation_result,
    )

    previous = IdempotencyResult(
        response_status=503,
        response_body=body,
    )

    job = SimpleNamespace(
        job_id=job_id,
        snapshot_type="revocation",
        status="completed",
        snapshot_version=43,
    )

    service.jobs.get_job.return_value = job

    service.snapshots.get_snapshot.return_value = SimpleNamespace(version=43)

    return SimpleNamespace(
        db=db,
        service=service,
        job=job,
        job_id=job_id,
        previous=previous,
        mutation_result=mutation_result,
    )


def test_successful_recovery(context):

    result = context.service.recover(context.previous)

    assert result.status_code == 200

    assert result.body == {
        **context.mutation_result,
        "snapshot_version": 43,
    }


def test_pending_job(context):

    context.job.status = "pending"
    context.job.snapshot_version = None

    result = context.service.recover(context.previous)

    assert result.status_code == 503
    assert result.body == pending_publication_body()

    context.service.snapshots.get_snapshot.assert_not_called()


def test_missing_job(context):

    context.service.jobs.get_job.return_value = None

    result = context.service.recover(context.previous)

    assert result.status_code == 503


def test_wrong_snapshot_type(context):

    context.job.snapshot_type = "directory"

    result = context.service.recover(context.previous)

    assert result.status_code == 503


def test_missing_snapshot(context):

    context.service.snapshots.get_snapshot.return_value = None

    result = context.service.recover(context.previous)

    assert result.status_code == 503


@pytest.mark.parametrize(
    "version",
    [None, 0, -1, True, "43", 2**63],
)
def test_invalid_version(context, version):

    context.job.snapshot_version = version

    result = context.service.recover(context.previous)

    assert result.status_code == 503


def test_existing_successful_response(context):

    previous = IdempotencyResult(
        response_status=200,
        response_body={
            "snapshot_version": 42,
        },
    )

    result = context.service.recover(previous)

    assert result.status_code == 200
    assert result.body == previous.response_body

    context.service.jobs.get_job.assert_not_called()


def test_internal_data_not_exposed(context):

    context.job.status = "pending"

    result = context.service.recover(context.previous)

    assert "_publication_recovery" not in result.body
    assert "mutation_result" not in result.body


def test_original_mutation_result_preserved(context):

    result = context.service.recover(context.previous)

    assert result.body["revocation_id"] == context.mutation_result["revocation_id"]

    assert result.body["effective_at_ms"] == context.mutation_result["effective_at_ms"]


def test_missing_recovery_metadata(context):

    previous = IdempotencyResult(
        response_status=503,
        response_body=pending_publication_body(),
    )

    result = context.service.recover(previous)

    assert result.status_code == 503


def test_invalid_job_id(context):

    previous = IdempotencyResult(
        response_status=503,
        response_body={
            "_publication_recovery": {
                "job_id": "invalid",
                "mutation_result": {},
            },
        },
    )

    result = context.service.recover(previous)

    assert result.status_code == 503


def test_job_row_locked(context):

    context.service.recover(context.previous)

    context.service.jobs.get_job.assert_called_once_with(
        context.job_id,
        for_update=True,
    )


def test_snapshot_lookup(context):

    context.service.recover(context.previous)

    context.service.snapshots.get_snapshot.assert_called_once_with(
        "revocation",
        43,
    )


def test_recovery_does_not_commit(context):

    context.service.recover(context.previous)

    context.db.commit.assert_not_called()


def test_invalid_pending_job_id():

    with pytest.raises(ValueError):
        create_pending_record(
            job_id="invalid",
            mutation_result={},
        )


def test_invalid_mutation_result():

    with pytest.raises(ValueError):
        create_pending_record(
            job_id=uuid4(),
            mutation_result=None,
        )
