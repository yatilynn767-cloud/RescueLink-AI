from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.offline_security import (
    Revocation,
    SignedSnapshot,
)


class OfflineSecurityRepository:

    def __init__(self, db: Session):
        self.db = db

    def add_revocation(
        self,
        revocation: Revocation,
    ) -> Revocation:

        self.db.add(revocation)
        self.db.flush()

        return revocation

    def list_revocations(self) -> list[Revocation]:

        statement = select(Revocation).order_by(
            Revocation.effective_at,
            Revocation.revocation_id,
        )

        return list(self.db.scalars(statement).all())

    def get_latest_snapshot(
        self,
        snapshot_type: str,
    ) -> SignedSnapshot | None:

        statement = (
            select(SignedSnapshot)
            .where(SignedSnapshot.snapshot_type == snapshot_type)
            .order_by(SignedSnapshot.version.desc())
            .limit(1)
        )

        return self.db.scalar(statement)

    def get_snapshot(
        self,
        snapshot_type: str,
        version: int,
    ) -> SignedSnapshot | None:

        statement = select(SignedSnapshot).where(
            SignedSnapshot.snapshot_type == snapshot_type,
            SignedSnapshot.version == version,
        )

        return self.db.scalar(statement)

    def add_snapshot(
        self,
        snapshot: SignedSnapshot,
    ) -> SignedSnapshot:

        self.db.add(snapshot)
        self.db.flush()

        return snapshot
