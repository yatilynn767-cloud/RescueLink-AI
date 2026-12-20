from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EncryptedPrivateKey(Base):
    __tablename__ = "encrypted_private_keys"

    __table_args__ = (
        CheckConstraint(
            "key_type IN ('signing', 'ephemeral')",
            name="ck_encrypted_key_type",
        ),
        CheckConstraint(
            """
            (
                key_type = 'signing'
                AND kid IS NOT NULL
                AND purpose IS NOT NULL
                AND purpose IN (
                    'credential',
                    'revocation',
                    'directory'
                )
                AND expires_at_ms IS NULL
            )
            OR
            (
                key_type = 'ephemeral'
                AND kid IS NULL
                AND purpose IS NULL
                AND expires_at_ms IS NOT NULL
                AND expires_at_ms > 0
            )
            """,
            name="ck_encrypted_key_metadata",
        ),
        CheckConstraint(
            "octet_length(nonce) = 12",
            name="ck_encrypted_key_nonce_length",
        ),
        CheckConstraint(
            "octet_length(ciphertext) = 48",
            name="ck_encrypted_key_ciphertext_length",
        ),
        CheckConstraint(
            "encryption_version = 1",
            name="ck_encrypted_key_version",
        ),
    )

    reference: Mapped[str] = mapped_column(
        Text,
        primary_key=True,
    )

    key_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    kid: Mapped[str | None] = mapped_column(
        Text,
        unique=True,
        nullable=True,
    )

    purpose: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True,
    )

    nonce: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    ciphertext: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    encryption_version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        server_default="1",
    )

    expires_at_ms: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )