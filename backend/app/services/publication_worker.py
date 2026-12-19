import logging
import math

from collections.abc import Callable

from threading import Event, Lock, Thread

from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import TrustedRoot

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.services.publication_retry import (
    PublicationRetryService,
    PublicationRetryResult,
)

from backend.app.services.periodic_snapshot_refresh import (
    PeriodicSnapshotRefreshService,
    SnapshotRefreshResult,
)

from backend.app.services.directory_maintenance import (
    DirectoryMaintenanceService,
)

logger = logging.getLogger(__name__)


DEFAULT_POLL_INTERVAL_SECONDS = 30

DEFAULT_BATCH_LIMIT = 100

DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = 30


class PublicationWorkerError(ValueError):
    pass


class PublicationWorker:

    def __init__(
        self,
        *,
        session_factory: Callable[[], Session],
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        batch_limit: int = DEFAULT_BATCH_LIMIT,
    ):

        if not callable(session_factory):

            raise PublicationWorkerError("Invalid database session factory")

        if (
            isinstance(poll_interval_seconds, bool)
            or not isinstance(
                poll_interval_seconds,
                (int, float),
            )
            or not math.isfinite(poll_interval_seconds)
            or not 1 <= poll_interval_seconds <= 3600
        ):

            raise PublicationWorkerError("Invalid publication polling interval")

        if type(batch_limit) is not int or not 1 <= batch_limit <= 1000:

            raise PublicationWorkerError("Invalid publication batch limit")

        self.session_factory = session_factory

        self.trusted_root = trusted_root

        self.key_provider = key_provider

        self.poll_interval_seconds = poll_interval_seconds

        self.batch_limit = batch_limit

        self._stop_event = Event()

        self._lifecycle_lock = Lock()

        self._execution_lock = Lock()

        self._thread: Thread | None = None

    @property
    def is_running(self) -> bool:

        with self._lifecycle_lock:

            return self._thread is not None and self._thread.is_alive()

    def run_once(self) -> PublicationRetryResult:

        with self._execution_lock:

            db = self.session_factory()

            try:

                service = PublicationRetryService(
                    db,
                    self.trusted_root,
                    self.key_provider,
                )

                result = service.retry_revocation_jobs(
                    limit=self.batch_limit,
                )

                if result.processed_count > 0:

                    logger.info(
                        "Publication retry completed: "
                        "processed=%s completed=%s "
                        "pending=%s snapshot_version=%s",
                        result.processed_count,
                        result.completed_count,
                        result.pending_count,
                        result.snapshot_version,
                    )

                return result

            except Exception:

                db.rollback()

                raise

            finally:

                db.close()

    def refresh_once(self) -> SnapshotRefreshResult:

        with self._execution_lock:

            db = self.session_factory()

            try:

                service = PeriodicSnapshotRefreshService(
                    db,
                    self.trusted_root,
                    self.key_provider,
                )

                result = service.refresh_if_due()

                if result.refreshed:

                    logger.info(
                        "Revocation snapshot refreshed: "
                        "reason=%s snapshot_version=%s",
                        result.reason,
                        result.snapshot_version,
                    )

                return result

            except Exception:

                db.rollback()

                raise

            finally:

                db.close()

    def refresh_directory_once(
        self,
    ) -> SnapshotRefreshResult:

        with self._execution_lock:

            db = self.session_factory()

            try:

                service = DirectoryMaintenanceService(
                    db,
                    self.trusted_root,
                    self.key_provider,
                )

                result = service.refresh_if_due(
                    limit=self.batch_limit,
                )

                if result.refreshed:

                    logger.info(
                        "Directory snapshot refreshed: "
                        "reason=%s snapshot_version=%s",
                        result.reason,
                        result.snapshot_version,
                    )

                return result

            except Exception:

                db.rollback()

                raise

            finally:

                db.close()

    def _run_loop(self) -> None:

        logger.info("Publication worker started")

        try:

            while not self._stop_event.is_set():

                retry_result = None

                # 1. Recover pending revocation jobs.

                try:

                    retry_result = self.run_once()

                except Exception:

                    logger.exception("Publication retry cycle failed")

                if self._stop_event.is_set():

                    break

                # 2. Refresh revocation snapshot
                # when no retry jobs were processed.

                if retry_result is not None and retry_result.processed_count == 0:

                    try:

                        self.refresh_once()

                    except Exception:

                        logger.exception("Revocation refresh failed")

                if self._stop_event.is_set():

                    break

                # 3. Refresh or recover directory snapshot.

                try:

                    self.refresh_directory_once()

                except Exception:

                    logger.exception("Directory refresh failed")

                # 4. Wait before the next cycle.

                if self._stop_event.wait(self.poll_interval_seconds):

                    break

        finally:

            logger.info("Publication worker stopped")

    def start(self) -> bool:

        with self._lifecycle_lock:

            if self._thread is not None and self._thread.is_alive():

                return False

            self._stop_event.clear()

            self._thread = Thread(
                target=self._run_loop,
                name="rescuelink-publication-worker",
                daemon=True,
            )

            try:

                self._thread.start()

            except Exception:

                self._thread = None

                raise

            return True

    def stop(
        self,
        *,
        timeout_seconds: float = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS,
    ) -> bool:

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(
                timeout_seconds,
                (int, float),
            )
            or not math.isfinite(timeout_seconds)
            or not 0 <= timeout_seconds <= 3600
        ):

            raise PublicationWorkerError("Invalid worker shutdown timeout")

        with self._lifecycle_lock:

            if self._thread is None:

                return True

            self._stop_event.set()

            self._thread.join(timeout=timeout_seconds)

            if self._thread.is_alive():

                logger.warning("Publication worker shutdown timed out")

                return False

            self._thread = None

            return True
