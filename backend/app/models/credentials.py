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
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class IssuerKey(Base):
    __tablename__ = "issuer_keys"

    __table_args__ = (
        CheckConstraint(
            "purpose IN ('credential', 'revocation', 'directory')",
            name="ck_issuer_key_purpose",
        ),
        CheckConstraint(
            "key_status IN ('active', 'retired', 'revoked')",
            name="ck_issuer_key_status",
        ),
        CheckConstraint(
            "octet_length(public_key) = 32",
            name="ck_issuer_public_key_length",
        ),
        CheckConstraint(
            "expires_at > not_before",
            name="ck_issuer_key_validity",
        ),
    )

    kid: Mapped[str] = mapped_column(
        Text,
        primary_key=True,
    )

    purpose: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    public_key: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    private_key_reference: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    key_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        server_default="active",
    )

    not_before: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    retired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class DeviceCredential(Base):
    __tablename__ = "device_credentials"

    __table_args__ = (
        CheckConstraint(
            "expires_at > issued_at",
            name="ck_credential_issue_expiry",
        ),
        CheckConstraint(
            "expires_at > not_before",
            name="ck_credential_validity",
        ),
        CheckConstraint(
            "jsonb_typeof(claims) = 'object'",
            name="ck_credential_claims_object",
        ),
    )

    credential_id: Mapped[UUID] = mapped_column(
        Uuid,
        primary_key=True,
        default=uuid4,
    )

    device_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("rescue_devices.device_id"),
        nullable=False,
        index=True,
    )

    enrollment_id: Mapped[UUID] = mapped_column(
        Uuid,
        ForeignKey("device_enrollments.enrollment_id"),
        nullable=False,
        unique=True,
    )

    issuer_kid: Mapped[str] = mapped_column(
        Text,
        ForeignKey("issuer_keys.kid"),
        nullable=False,
        index=True,
    )

    credential_jws: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    claims: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False,
    )

    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    not_before: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
