"""Device identity and enrollment database models."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RescueDevice(Base):
    __tablename__ = "rescue_devices"

    __table_args__ = (
        CheckConstraint(
            "device_status IN ('active', 'revoked')",
            name="ck_rescue_device_status",
        ),
        CheckConstraint(
            "device_id ~ '^[0-9a-f]{64}$'",
            name="ck_rescue_device_fingerprint",
        ),
        CheckConstraint(
            "octet_length(signing_public_key) = 32",
            name="ck_rescue_device_signing_key",
        ),
        CheckConstraint(
            "octet_length(exchange_public_key) = 32",
            name="ck_rescue_device_exchange_key",
        ),
    )

    device_id: Mapped[str] = mapped_column(String(64), primary_key=True)

    team_id: Mapped[UUID] = mapped_column(
        ForeignKey("rescue_teams.team_id"),
        index=True,
    )

    member_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_members.member_id"),
        index=True,
    )

    signing_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    exchange_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    device_status: Mapped[str] = mapped_column(String(20), server_default="active")

    enrolled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )


class DeviceEnrollmentChallenge(Base):
    __tablename__ = "device_enrollment_challenges"

    __table_args__ = (
        CheckConstraint(
            "purpose IN ('enroll', 'renew')",
            name="ck_enrollment_challenge_purpose",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_enrollment_challenge_expiry",
        ),
        CheckConstraint(
            "device_id ~ '^[0-9a-f]{64}$'",
            name="ck_challenge_fingerprint",
        ),
        CheckConstraint(
            "octet_length(signing_public_key) = 32",
            name="ck_challenge_signing_key",
        ),
        CheckConstraint(
            "octet_length(exchange_public_key) = 32",
            name="ck_challenge_exchange_key",
        ),
        CheckConstraint(
            "octet_length(nonce) = 32",
            name="ck_challenge_nonce",
        ),
        CheckConstraint(
            "octet_length(server_x25519_public_key) = 32",
            name="ck_challenge_server_key",
        ),
        CheckConstraint(
            """
            (
                consumed_at IS NULL
                AND proof_hash IS NULL
            )
            OR
            (
                consumed_at IS NOT NULL
                AND proof_hash IS NOT NULL
                AND ephemeral_key_reference IS NULL
            )
            """,
            name="ck_challenge_consumption",
        ),
        CheckConstraint(
            "proof_hash IS NULL OR " "proof_hash ~ '^[0-9a-f]{64}$'",
            name="ck_challenge_proof_hash",
        ),
    )

    challenge_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)

    member_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_members.member_id"),
        index=True,
    )

    team_id: Mapped[UUID] = mapped_column(
        ForeignKey("rescue_teams.team_id"),
        index=True,
    )

    device_id: Mapped[str] = mapped_column(String(64), index=True)

    signing_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    exchange_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    nonce: Mapped[bytes] = mapped_column(LargeBinary)

    server_x25519_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    ephemeral_key_reference: Mapped[str | None] = mapped_column(Text)

    purpose: Mapped[str] = mapped_column(String(20))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    proof_hash: Mapped[str | None] = mapped_column(String(64))


class DeviceEnrollment(Base):
    __tablename__ = "device_enrollments"

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="ck_device_enrollment_status",
        ),
        CheckConstraint(
            "purpose IN ('enroll', 'renew')",
            name="ck_device_enrollment_purpose",
        ),
        CheckConstraint(
            "device_id ~ '^[0-9a-f]{64}$'",
            name="ck_enrollment_fingerprint",
        ),
        CheckConstraint(
            "octet_length(signing_public_key) = 32",
            name="ck_enrollment_signing_key",
        ),
        CheckConstraint(
            "octet_length(exchange_public_key) = 32",
            name="ck_enrollment_exchange_key",
        ),
        CheckConstraint(
            """
            (
                status = 'pending'
                AND decided_at IS NULL
                AND decided_by IS NULL
                AND decision_reason IS NULL
            )
            OR
            (
                status IN ('approved', 'rejected')
                AND decided_at IS NOT NULL
                AND decided_by IS NOT NULL
                AND decision_reason IS NOT NULL
            )
            """,
            name="ck_enrollment_decision_fields",
        ),
    )

    enrollment_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)

    challenge_id: Mapped[UUID] = mapped_column(
        ForeignKey("device_enrollment_challenges.challenge_id"),
        unique=True,
    )

    team_id: Mapped[UUID] = mapped_column(
        ForeignKey("rescue_teams.team_id"),
        index=True,
    )

    member_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_members.member_id"),
        index=True,
    )

    device_id: Mapped[str] = mapped_column(String(64), index=True)

    signing_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    exchange_public_key: Mapped[bytes] = mapped_column(LargeBinary)

    purpose: Mapped[str] = mapped_column(String(20))

    status: Mapped[str] = mapped_column(
        String(20),
        server_default="pending",
        index=True,
    )

    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    decided_by: Mapped[UUID | None] = mapped_column(ForeignKey("admin_users.admin_id"))

    decision_reason: Mapped[str | None] = mapped_column(Text)
