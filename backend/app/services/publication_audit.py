from uuid import UUID, NAMESPACE_URL, uuid5

from sqlalchemy.orm import Session

from app.services.audit import record_audit

from backend.app.models.publication_jobs import (
    PublicationJob,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

SYSTEM_ACTOR_ID = uuid5(
    NAMESPACE_URL,
    "rescuelink:system:publication-worker",
)

SYSTEM_ACTOR_TYPE = "system"

RECOVERY_ACTION = "publication_recovery_completed"

MAX_SNAPSHOT_VERSION = 2**63 - 1


class PublicationAuditError(ValueError):
    pass


class PublicationAuditService:

    def __init__(
        self,
        db: Session,
    ):
        self.db = db

    def record_recovery_completed(
        self,
        job: PublicationJob,
    ) -> None:

        if not isinstance(job.job_id, UUID):

            raise PublicationAuditError("Invalid publication job ID")

        if job.snapshot_type not in {
            "revocation",
            "directory",
        }:

            raise PublicationAuditError("Invalid snapshot type")

        if job.status != "completed":

            raise PublicationAuditError("Publication job is not completed")

        if (
            type(job.snapshot_version) is not int
            or not 1 <= job.snapshot_version <= MAX_SNAPSHOT_VERSION
        ):

            raise PublicationAuditError("Invalid snapshot version")

        if job.completed_at is None:

            raise PublicationAuditError("Missing publication completion time")

        if type(job.attempt_count) is not int or job.attempt_count < 0:

            raise PublicationAuditError("Invalid publication attempt count")

        completed_at_ms = to_unix_ms(job.completed_at)

        record_audit(
            self.db,
            actor_type=SYSTEM_ACTOR_TYPE,
            actor_id=SYSTEM_ACTOR_ID,
            action=RECOVERY_ACTION,
            target_type="publication_job",
            target_id=str(job.job_id),
            reason="Pending snapshot publication recovered",
            metadata={
                "snapshot_type": job.snapshot_type,
                "snapshot_version": job.snapshot_version,
                "completed_at_ms": completed_at_ms,
                "attempt_count": job.attempt_count,
            },
        )
