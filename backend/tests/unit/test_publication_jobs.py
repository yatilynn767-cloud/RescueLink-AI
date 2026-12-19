from datetime import datetime, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.models.publication_jobs import (
    PublicationJob,
)

from backend.app.repositories.publication_jobs import (
    PublicationJobRepository,
    PublicationJobError,
)


@pytest.fixture
def db():

    return MagicMock()


@pytest.fixture
def repository(db):

    return PublicationJobRepository(db)


@pytest.fixture
def job(repository):

    return repository.enqueue(snapshot_type="revocation")


@pytest.mark.parametrize(
    "snapshot_type",
    ["revocation", "directory"],
)
def test_enqueue(
    repository,
    db,
    snapshot_type,
):

    result = repository.enqueue(snapshot_type=snapshot_type)

    assert result.job_id is not None

    assert result.snapshot_type == snapshot_type

    assert result.status == "pending"

    assert result.attempt_count == 0

    db.add.assert_called_once_with(result)

    db.commit.assert_not_called()


@pytest.mark.parametrize(
    "snapshot_type",
    ["trust", "unknown", ""],
)
def test_invalid_snapshot_type(
    repository,
    snapshot_type,
):

    with pytest.raises(PublicationJobError):

        repository.enqueue(snapshot_type=snapshot_type)


def test_get_job(
    repository,
    db,
    job,
):

    db.scalar.return_value = job

    result = repository.get_job(job.job_id)

    assert result is job


def test_missing_job(
    repository,
    db,
):

    db.scalar.return_value = None

    result = repository.get_job(uuid4())

    assert result is None


def test_invalid_job_id(repository):

    with pytest.raises(PublicationJobError):

        repository.get_job("invalid")


def test_get_due_jobs(
    repository,
    db,
    job,
):

    db.scalars.return_value.all.return_value = [job]

    result = repository.get_due_jobs(snapshot_type="revocation")

    assert result == [job]


@pytest.mark.parametrize(
    "limit",
    [0, -1, 1001, True, "100"],
)
def test_invalid_limit(
    repository,
    limit,
):

    with pytest.raises(PublicationJobError):

        repository.get_due_jobs(
            snapshot_type="revocation",
            limit=limit,
        )


def test_mark_completed(
    repository,
    job,
):

    repository.mark_completed(
        job,
        snapshot_version=42,
    )

    assert job.status == "completed"

    assert job.snapshot_version == 42

    assert job.completed_at is not None

    assert job.last_error_code is None


@pytest.mark.parametrize(
    "version",
    [0, -1, True, "42", 2**63],
)
def test_invalid_version(
    repository,
    job,
    version,
):

    with pytest.raises(PublicationJobError):

        repository.mark_completed(
            job,
            snapshot_version=version,
        )


def test_schedule_retry(
    repository,
    job,
):

    before = datetime.now(timezone.utc)

    repository.schedule_retry(
        job,
        error_code="PUBLICATION_FAILED",
    )

    assert job.status == "pending"

    assert job.attempt_count == 1

    assert job.last_error_code == "PUBLICATION_FAILED"

    delay = (job.next_attempt_at - before).total_seconds()

    assert 30 <= delay < 35


def test_maximum_retry_delay(
    repository,
    job,
):

    job.attempt_count = 100

    before = datetime.now(timezone.utc)

    repository.schedule_retry(
        job,
        error_code="SIGNING_KEY_UNAVAILABLE",
    )

    delay = (job.next_attempt_at - before).total_seconds()

    assert 3600 <= delay < 3605


def test_invalid_error_code(
    repository,
    job,
):

    with pytest.raises(PublicationJobError):

        repository.schedule_retry(
            job,
            error_code="Sensitive internal error",
        )


def test_completed_job_cannot_retry(
    repository,
    job,
):

    repository.mark_completed(
        job,
        snapshot_version=42,
    )

    with pytest.raises(PublicationJobError):

        repository.schedule_retry(
            job,
            error_code="PUBLICATION_FAILED",
        )


def test_completed_job_cannot_complete_again(
    repository,
    job,
):

    repository.mark_completed(
        job,
        snapshot_version=42,
    )

    with pytest.raises(PublicationJobError):

        repository.mark_completed(
            job,
            snapshot_version=43,
        )


def test_repository_does_not_commit(
    repository,
    db,
    job,
):

    repository.schedule_retry(
        job,
        error_code="PUBLICATION_FAILED",
    )

    repository.mark_completed(
        job,
        snapshot_version=42,
    )

    db.commit.assert_not_called()


def test_model_table():

    assert PublicationJob.__tablename__ == "publication_jobs"
