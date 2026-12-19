from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend.app.models.offline_security import (
    SignedSnapshot,
)

MAX_SNAPSHOT_VERSION = 2**63 - 1


# Reserved PostgreSQL advisory lock namespace.
# Keep these IDs consistent across all workers.

SNAPSHOT_LOCK_IDS = {
    "trust": 810001,
    "revocation": 810002,
    "directory": 810003,
}


class SnapshotVersionError(ValueError):
    pass


class SnapshotVersionService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

    def acquire_lock(
        self,
        snapshot_type: str,
    ) -> None:

        if not isinstance(snapshot_type, str) or snapshot_type not in SNAPSHOT_LOCK_IDS:

            raise SnapshotVersionError("Unsupported snapshot type")

        lock_id = SNAPSHOT_LOCK_IDS[snapshot_type]

        self.db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {
                "lock_id": lock_id,
            },
        )

    def allocate_next_version(
        self,
        snapshot_type: str,
    ) -> int:

        self.acquire_lock(snapshot_type)

        latest_version = self.db.scalar(
            select(func.max(SignedSnapshot.version)).where(
                SignedSnapshot.snapshot_type == snapshot_type
            )
        )

        if latest_version is None:

            return 1

        if (
            type(latest_version) is not int
            or latest_version < 1
            or latest_version >= MAX_SNAPSHOT_VERSION
        ):

            raise SnapshotVersionError("Invalid or exhausted snapshot version")

        return latest_version + 1
