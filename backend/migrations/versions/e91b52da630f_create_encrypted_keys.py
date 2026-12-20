"""Create encrypted private key storage.

Revision ID: e91b52da630f
Revises: d82a41c9e705
"""

from alembic import op
import sqlalchemy as sa

revision = "e91b52da630f"
down_revision = "d82a41c9e705"
branch_labels = None
depends_on = None


def upgrade() -> None:

    op.create_table(
        "encrypted_private_keys",
        sa.Column("reference", sa.Text(), primary_key=True),
        sa.Column("key_type", sa.String(20), nullable=False),
        sa.Column("kid", sa.Text(), unique=True, nullable=True),
        sa.Column("purpose", sa.String(20), nullable=True),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column(
            "encryption_version",
            sa.BigInteger(),
            server_default="1",
            nullable=False,
        ),
        sa.Column(
            "expires_at_ms",
            sa.BigInteger(),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "key_type IN ('signing', 'ephemeral')",
            name="ck_encrypted_key_type",
        ),
        sa.CheckConstraint(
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
        sa.CheckConstraint(
            "octet_length(nonce) = 12",
            name="ck_encrypted_key_nonce_length",
        ),
        sa.CheckConstraint(
            "octet_length(ciphertext) = 48",
            name="ck_encrypted_key_ciphertext_length",
        ),
        sa.CheckConstraint(
            "encryption_version = 1",
            name="ck_encrypted_key_version",
        ),
    )

    op.create_index(
        "ix_encrypted_private_keys_expires_at_ms",
        "encrypted_private_keys",
        ["expires_at_ms"],
        unique=False,
    )


def downgrade() -> None:

    op.drop_index(
        "ix_encrypted_private_keys_expires_at_ms",
        table_name="encrypted_private_keys",
    )

    op.drop_table("encrypted_private_keys")
