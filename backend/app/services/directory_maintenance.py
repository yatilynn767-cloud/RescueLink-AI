import logging

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import TrustedRoot

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.models.publication_jobs import PublicationJob

from backend.app.repositories.publication_jobs import (
    PublicationJobRepository,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.services.directory_snapshot_publication import (
    DirectorySnapshotPublicationService,
)

from backend.app.services.periodic_snapshot_refresh import (
    SnapshotRefreshResult,
    get_refresh_reason,
)

logger = logging.getLogger(__name__)


class DirectoryMaintenanceService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db

        self.jobs = PublicationJobRepository(db)

        self.repository = OfflineSecurityRepository(db)

        self.publication = DirectorySnapshotPublicationService(
            db,
            trusted_root,
            key_provider,
        )

    def refresh_if_due(
        self,
        *,
        limit: int = 100,
    ) -> SnapshotRefreshResult:

        try:

            self.publication.acquire_publication_locks()

            now = datetime.now(timezone.utc)

            jobs = self.jobs.get_due_jobs(
                snapshot_type="directory",
                limit=limit,
            )

            latest = self.repository.get_latest_snapshot("directory")

            reason = get_refresh_reason(
                latest,
                now=now,
            )

            pending = self.db.scalar(
                select(PublicationJob.job_id)
                .where(
                    PublicationJob.snapshot_type == "directory",
                    PublicationJob.status == "pending",
                )
                .limit(1)
            )

            if not jobs:

                if pending is not None:

                    self.db.commit()

                    return SnapshotRefreshResult(
                        refreshed=False,
                        reason="retry_backoff",
                        snapshot_version=None,
                    )

                if reason is None:

                    version = latest.version

                    self.db.commit()

                    return SnapshotRefreshResult(
                        refreshed=False,
                        reason="not_due",
                        snapshot_version=version,
                    )

                jobs = [
                    self.jobs.enqueue(
                        snapshot_type="directory",
                    )
                ]

            try:

                with self.db.begin_nested():

                    snapshot = self.publication.stage_snapshot()

                    version = snapshot.version

                    for job in jobs:

                        self.jobs.mark_completed(
                            job,
                            snapshot_version=version,
                        )

                    self.db.flush()

            except Exception:

                logger.exception("Directory publication failed")

                for job in jobs:

                    self.jobs.schedule_retry(
                        job,
                        error_code="PUBLICATION_FAILED",
                    )

                self.db.commit()

                return SnapshotRefreshResult(
                    refreshed=False,
                    reason="publication_pending",
                    snapshot_version=None,
                )

            self.db.commit()

            return SnapshotRefreshResult(
                refreshed=True,
                reason=reason or "recovery",
                snapshot_version=version,
            )

        except Exception:

            self.db.rollback()

            raise
