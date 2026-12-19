import logging

from dataclasses import dataclass

from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.repositories.publication_jobs import (
    PublicationJobRepository,
)

from backend.app.services.revocation_snapshot_publication import (
    RevocationSnapshotPublicationService,
)

from backend.app.services.publication_audit import (
    PublicationAuditService,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class PublicationRetryResult:

    processed_count: int

    completed_count: int

    pending_count: int

    snapshot_version: int | None


class PublicationRetryService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):

        self.db = db

        self.jobs = PublicationJobRepository(db)

        self.publication_service = RevocationSnapshotPublicationService(
            db,
            trusted_root,
            key_provider,
        )

        self.audit_service = PublicationAuditService(db)

    def retry_revocation_jobs(
        self,
        *,
        limit: int = 100,
    ) -> PublicationRetryResult:

        try:

            self.publication_service.acquire_publication_locks()

            jobs = self.jobs.get_due_jobs(
                snapshot_type="revocation",
                limit=limit,
            )

            if not jobs:

                self.db.commit()

                return PublicationRetryResult(
                    processed_count=0,
                    completed_count=0,
                    pending_count=0,
                    snapshot_version=None,
                )

            processed_count = len(jobs)

            try:

                with self.db.begin_nested():

                    snapshot = self.publication_service.stage_snapshot()

                    snapshot_version = snapshot.version

                    for job in jobs:

                        self.jobs.mark_completed(
                            job,
                            snapshot_version=snapshot_version,
                        )

                        self.audit_service.record_recovery_completed(job)

                    self.db.flush()

            except Exception:

                logger.exception("Publication recovery transaction failed")

                for job in jobs:

                    self.jobs.schedule_retry(
                        job,
                        error_code="PUBLICATION_FAILED",
                    )

                self.db.flush()

                self.db.commit()

                return PublicationRetryResult(
                    processed_count=processed_count,
                    completed_count=0,
                    pending_count=processed_count,
                    snapshot_version=None,
                )

            self.db.commit()

            return PublicationRetryResult(
                processed_count=processed_count,
                completed_count=processed_count,
                pending_count=0,
                snapshot_version=snapshot_version,
            )

        except Exception:

            self.db.rollback()

            raise
