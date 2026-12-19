from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.publication_jobs import (
    PublicationJob,
)

VALID_SNAPSHOT_TYPES = {
    "revocation",
    "directory",
}


VALID_ERROR_CODES = {
    "SIGNING_KEY_UNAVAILABLE",
    "PUBLICATION_FAILED",
    "TRUST_UNAVAILABLE",
}


class PublicationJobError(ValueError):
    pass


class PublicationJobRepository:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

    def enqueue(
        self,
        *,
        snapshot_type: str,
    ) -> PublicationJob:

        if snapshot_type not in VALID_SNAPSHOT_TYPES:

            raise PublicationJobError("Unsupported snapshot type")

        now = datetime.now(timezone.utc)

        job = PublicationJob(
            job_id=uuid4(),
            snapshot_type=snapshot_type,
            status="pending",
            attempt_count=0,
            next_attempt_at=now,
            created_at=now,
            updated_at=now,
        )

        self.db.add(job)

        self.db.flush()

        return job

    def get_job(
        self,
        job_id: UUID,
        *,
        for_update: bool = False,
    ) -> PublicationJob | None:

        if not isinstance(job_id, UUID):

            raise PublicationJobError("Invalid job ID")

        statement = select(PublicationJob).where(PublicationJob.job_id == job_id)

        if for_update:

            statement = statement.with_for_update().execution_options(
                populate_existing=True
            )

        return self.db.scalar(statement)

    def get_due_jobs(
        self,
        *,
        snapshot_type: str,
        limit: int = 100,
    ) -> list[PublicationJob]:

        if snapshot_type not in VALID_SNAPSHOT_TYPES:

            raise PublicationJobError("Unsupported snapshot type")

        if type(limit) is not int or not 1 <= limit <= 1000:

            raise PublicationJobError("Invalid job limit")

        now = datetime.now(timezone.utc)

        statement = (
            select(PublicationJob)
            .where(
                PublicationJob.snapshot_type == snapshot_type,
                PublicationJob.status == "pending",
                PublicationJob.next_attempt_at <= now,
            )
            .order_by(
                PublicationJob.next_attempt_at,
                PublicationJob.job_id,
            )
            .limit(limit)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )

        return list(self.db.scalars(statement).all())

    def mark_completed(
        self,
        job: PublicationJob,
        *,
        snapshot_version: int,
    ) -> None:

        if job.status != "pending":

            raise PublicationJobError("Job is not pending")

        if type(snapshot_version) is not int or not 1 <= snapshot_version <= 2**63 - 1:

            raise PublicationJobError("Invalid snapshot version")

        now = datetime.now(timezone.utc)

        job.status = "completed"

        job.snapshot_version = snapshot_version

        job.completed_at = now

        job.updated_at = now

        job.last_error_code = None

        self.db.flush()

    def schedule_retry(
        self,
        job: PublicationJob,
        *,
        error_code: str,
    ) -> None:

        if job.status != "pending":

            raise PublicationJobError("Job is not pending")

        if error_code not in VALID_ERROR_CODES:

            raise PublicationJobError("Unsupported error code")

        now = datetime.now(timezone.utc)

        job.attempt_count = min(
            job.attempt_count + 1,
            2**31 - 1,
        )

        delay_seconds = min(
            30
            * 2
            ** min(
                job.attempt_count - 1,
                7,
            ),
            3600,
        )

        job.next_attempt_at = now + timedelta(seconds=delay_seconds)

        job.last_error_code = error_code

        job.updated_at = now

        self.db.flush()
