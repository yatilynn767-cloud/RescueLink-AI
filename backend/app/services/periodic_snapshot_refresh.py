from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.services.revocation_snapshot_publication import (
    RevocationSnapshotPublicationService,
)

REFRESH_INTERVAL = timedelta(hours=24)

EXPIRY_SAFETY_MARGIN = timedelta(hours=1)


@dataclass(frozen=True, slots=True)
class SnapshotRefreshResult:

    refreshed: bool

    reason: str

    snapshot_version: int | None


def get_refresh_reason(
    snapshot,
    *,
    now: datetime,
) -> str | None:

    if now.tzinfo is None or now.utcoffset() is None:

        raise ValueError("Current time must be timezone-aware")

    if snapshot is None:

        return "missing"

    if (
        snapshot.issued_at.tzinfo is None
        or snapshot.issued_at.utcoffset() is None
        or snapshot.expires_at.tzinfo is None
        or snapshot.expires_at.utcoffset() is None
    ):

        raise ValueError("Invalid snapshot timestamps")

    if snapshot.expires_at <= snapshot.issued_at:

        raise ValueError("Invalid snapshot validity period")

    if snapshot.issued_at > now:

        raise ValueError("Snapshot issue time is in the future")

    if snapshot.expires_at <= now:

        return "expired"

    if now - snapshot.issued_at >= REFRESH_INTERVAL:

        return "daily_refresh"

    if snapshot.expires_at - now <= EXPIRY_SAFETY_MARGIN:

        return "near_expiry"

    return None


class PeriodicSnapshotRefreshService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

        self.publication_service = RevocationSnapshotPublicationService(
            db,
            trusted_root,
            key_provider,
        )

    def refresh_if_due(
        self,
    ) -> SnapshotRefreshResult:

        try:

            # Acquire locks before reading the
            # latest snapshot to prevent duplicates.

            self.publication_service.acquire_publication_locks()

            now = datetime.now(timezone.utc)

            snapshot = self.repository.get_latest_snapshot("revocation")

            reason = get_refresh_reason(
                snapshot,
                now=now,
            )

            if reason is None:

                result = SnapshotRefreshResult(
                    refreshed=False,
                    reason="not_due",
                    snapshot_version=snapshot.version,
                )

                self.db.commit()

                return result

            new_snapshot = self.publication_service.stage_snapshot(
                now=now,
            )

            result = SnapshotRefreshResult(
                refreshed=True,
                reason=reason,
                snapshot_version=new_snapshot.version,
            )

            self.db.flush()

            self.db.commit()

            return result

        except Exception:

            self.db.rollback()

            raise
