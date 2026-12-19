from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    Uuid,
    func,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.db.base import Base


class PublicationJob(Base):

    __tablename__ = "publication_jobs"

    __table_args__ = (
        CheckConstraint(
            "snapshot_type IN ('revocation', 'directory')",
            name="ck_publication_jobs_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'completed')",
            name="ck_publication_jobs_status",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_publication_jobs_attempts",
        ),
        CheckConstraint(
            """
            (
                status = 'pending'
                AND completed_at IS NULL
                AND snapshot_version IS NULL
            )
            OR
            (
                status = 'completed'
                AND completed_at IS NOT NULL
                AND snapshot_version IS NOT NULL
                AND snapshot_version > 0
            )
            """,
            name="ck_publication_jobs_completion",
        ),
        Index(
            "ix_publication_jobs_pending",
            "snapshot_type",
            "status",
            "next_attempt_at",
        ),
    )

    job_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    snapshot_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="pending",
        server_default="pending",
    )

    attempt_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )

    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    snapshot_version: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
    )

    last_error_code: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
