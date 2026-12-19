"""Create durable publication jobs.

Revision ID: d82a41c9e705
Revises: b7d91e2a640c
"""

from alembic import op

import sqlalchemy as sa

revision = "d82a41c9e705"

down_revision = "b7d91e2a640c"

branch_labels = None

depends_on = None


def upgrade() -> None:

    op.create_table(
        "publication_jobs",
        sa.Column(
            "job_id",
            sa.Uuid(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "snapshot_type",
            sa.String(20),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(20),
            server_default="pending",
            nullable=False,
        ),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            server_default="0",
            nullable=False,
        ),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "snapshot_version",
            sa.BigInteger(),
            nullable=True,
        ),
        sa.Column(
            "last_error_code",
            sa.String(64),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint("job_id"),
        sa.CheckConstraint(
            "snapshot_type IN ('revocation', 'directory')",
            name="ck_publication_jobs_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'completed')",
            name="ck_publication_jobs_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_publication_jobs_attempts",
        ),
        sa.CheckConstraint(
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
    )

    op.create_index(
        "ix_publication_jobs_pending",
        "publication_jobs",
        [
            "snapshot_type",
            "status",
            "next_attempt_at",
        ],
        unique=False,
    )


def downgrade() -> None:

    op.drop_index(
        "ix_publication_jobs_pending",
        table_name="publication_jobs",
    )

    op.drop_table("publication_jobs")
