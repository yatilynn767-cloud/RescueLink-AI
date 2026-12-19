from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Revocation(Base):
    __tablename__ = "revocations"

    __table_args__ = (
        CheckConstraint(
            """
            (
                target_type = 'credential'
                AND credential_id IS NOT NULL
                AND device_id IS NULL
                AND issuer_kid IS NULL
                AND team_id IS NULL
            )
            OR
            (
                target_type = 'device'
                AND credential_id IS NULL
                AND device_id IS NOT NULL
                AND issuer_kid IS NULL
                AND team_id IS NULL
            )
            OR
            (
                target_type = 'issuer_key'
                AND credential_id IS NULL
                AND device_id IS NULL
                AND issuer_kid IS NOT NULL
                AND team_id IS NULL
            )
            OR
            (
                target_type = 'team'
                AND credential_id IS NULL
                AND device_id IS NULL
                AND issuer_kid IS NULL
                AND team_id IS NOT NULL
            )
            """,
            name="ck_revocation_exact_target",
        ),
    )

    revocation_id: Mapped[UUID] = mapped_column(
        Uuid,
        primary_key=True,
        default=uuid4,
    )

    target_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    credential_id: Mapped[UUID | None] = mapped_column(
        Uuid,
        ForeignKey("device_credentials.credential_id"),
        nullable=True,
        unique=True,
    )

    device_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("rescue_devices.device_id"),
        nullable=True,
        unique=True,
    )

    issuer_kid: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey("issuer_keys.kid"),
        nullable=True,
        unique=True,
    )

    team_id: Mapped[UUID | None] = mapped_column(
        Uuid,
        ForeignKey("rescue_teams.team_id"),
        nullable=True,
        unique=True,
    )

    admin_id: Mapped[UUID] = mapped_column(
        Uuid,
        ForeignKey("admin_users.admin_id"),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    effective_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )


class SignedSnapshot(Base):
    __tablename__ = "signed_snapshots"

    __table_args__ = (
        CheckConstraint(
            "snapshot_type IN ('trust', 'revocation', 'directory')",
            name="ck_snapshot_type",
        ),
        CheckConstraint(
            "version > 0",
            name="ck_snapshot_positive_version",
        ),
        CheckConstraint(
            "content_hash ~ '^[0-9a-f]{64}$'",
            name="ck_snapshot_content_hash",
        ),
        CheckConstraint(
            "expires_at > issued_at",
            name="ck_snapshot_validity",
        ),
    )

    snapshot_type: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )

    version: Mapped[int] = mapped_column(
        BigInteger,
        primary_key=True,
    )

    signed_jws: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    content_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    signing_kid: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    published_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
