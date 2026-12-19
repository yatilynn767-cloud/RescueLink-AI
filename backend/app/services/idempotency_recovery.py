from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.services.idempotency import IdempotencyResult

from backend.app.repositories.publication_jobs import (
    PublicationJobRepository,
)
from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)


@dataclass(frozen=True, slots=True)
class RecoveredResponse:
    status_code: int
    body: dict


def pending_publication_body() -> dict:
    return {
        "error": {
            "code": "PUBLICATION_PENDING",
            "message": ("Revocation recorded; " "snapshot publication pending"),
        }
    }


def create_pending_record(
    *,
    job_id: UUID,
    mutation_result: dict,
) -> dict:

    if not isinstance(job_id, UUID):
        raise ValueError("Invalid publication job ID")

    if not isinstance(mutation_result, dict):
        raise ValueError("Invalid mutation result")

    return {
        **pending_publication_body(),
        "_publication_recovery": {
            "job_id": str(job_id),
            "mutation_result": dict(mutation_result),
        },
    }


class IdempotencyRecoveryService:

    def __init__(self, db: Session):
        self.db = db
        self.jobs = PublicationJobRepository(db)
        self.snapshots = OfflineSecurityRepository(db)

    def recover(
        self,
        previous: IdempotencyResult,
    ) -> RecoveredResponse:

        body = previous.response_body

        if not isinstance(body, dict):
            raise APIError(
                "SERVICE_UNAVAILABLE",
                "Invalid saved operation result",
                503,
            )

        if previous.response_status != 503:
            return RecoveredResponse(
                status_code=previous.response_status,
                body={
                    key: value
                    for key, value in body.items()
                    if key != "_publication_recovery"
                },
            )

        recovery = body.get("_publication_recovery")

        if not isinstance(recovery, dict):
            return self._pending()

        try:
            job_id = UUID(recovery["job_id"])
            mutation_result = recovery["mutation_result"]

        except (KeyError, ValueError, TypeError, AttributeError):
            return self._pending()

        if not isinstance(mutation_result, dict):
            return self._pending()

        job = self.jobs.get_job(
            job_id,
            for_update=True,
        )

        if job is None:
            return self._pending()

        if job.snapshot_type != "revocation":
            return self._pending()

        if job.status != "completed":
            return self._pending()

        version = job.snapshot_version

        if type(version) is not int or not 1 <= version <= 2**63 - 1:
            return self._pending()

        snapshot = self.snapshots.get_snapshot(
            "revocation",
            version,
        )

        if snapshot is None:
            return self._pending()

        return RecoveredResponse(
            status_code=200,
            body={
                **mutation_result,
                "snapshot_version": version,
            },
        )

    @staticmethod
    def _pending() -> RecoveredResponse:
        return RecoveredResponse(
            status_code=503,
            body=pending_publication_body(),
        )
