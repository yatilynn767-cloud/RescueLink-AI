"""Add durable storage for direct online One-Touch SOS intake.

Revision ID: f2a6c8d0e4b1
Revises: e91b52da630f
"""

from alembic import op
import sqlalchemy as sa
from geoalchemy2 import Geometry
from sqlalchemy.dialects import postgresql


revision = "f2a6c8d0e4b1"
down_revision = "e91b52da630f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sos_incidents",
        sa.Column("sos_id", sa.String(length=32), nullable=False),
        sa.Column("origin_device_id", sa.String(length=64), nullable=False),
        sa.Column("input_type", sa.String(length=20), nullable=False),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("reported_at_ms", sa.BigInteger(), nullable=False),
        sa.Column(
            "location",
            Geometry(geometry_type="POINT", srid=4326, spatial_index=False),
            nullable=True,
        ),
        sa.Column("location_accuracy_m", sa.Float(), nullable=True),
        sa.Column("location_captured_at_ms", sa.BigInteger(), nullable=True),
        sa.Column("reported_township_id", sa.Text(), nullable=True),
        sa.Column("township_source", sa.String(length=20), nullable=True),
        sa.Column("boundary_dataset_version", sa.Text(), nullable=True),
        sa.Column(
            "event_data",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "assignment_status",
            sa.String(length=24),
            server_default="unassigned",
            nullable=False,
        ),
        sa.Column(
            "rescue_status",
            sa.String(length=24),
            server_default="unconfirmed",
            nullable=False,
        ),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "sos_id ~ '^[0-9a-f]{32}$'",
            name="ck_sos_incident_id_format",
        ),
        sa.CheckConstraint(
            "origin_device_id ~ '^[0-9a-f]{64}$'",
            name="ck_sos_origin_device_id_format",
        ),
        sa.CheckConstraint(
            "input_type = 'one_touch'",
            name="ck_sos_input_type",
        ),
        sa.CheckConstraint(
            "language IN ('my', 'en')",
            name="ck_sos_language",
        ),
        sa.CheckConstraint(
            "assignment_status IN ('unassigned', 'assigned', 'handoff_pending', 'closed')",
            name="ck_sos_assignment_status",
        ),
        sa.CheckConstraint(
            "rescue_status IN ('unconfirmed', 'acknowledged', 'on_the_way', 'rescued')",
            name="ck_sos_rescue_status",
        ),
        sa.CheckConstraint(
            "location_accuracy_m IS NULL OR location_accuracy_m >= 0",
            name="ck_sos_location_accuracy",
        ),
        sa.PrimaryKeyConstraint("sos_id"),
    )
    op.create_index(
        "ix_sos_incidents_location",
        "sos_incidents",
        ["location"],
        unique=False,
        postgresql_using="gist",
    )
    op.create_index(
        "ix_sos_incidents_received_at",
        "sos_incidents",
        ["received_at"],
        unique=False,
    )

    op.create_table(
        "incident_events",
        sa.Column("event_id", sa.String(length=32), nullable=False),
        sa.Column("sos_id", sa.String(length=32), nullable=False),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("actor_device_id", sa.String(length=64), nullable=False),
        sa.Column("event_jws", sa.Text(), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column("reported_at_ms", sa.BigInteger(), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_id ~ '^[0-9a-f]{32}$'",
            name="ck_incident_event_id_format",
        ),
        sa.CheckConstraint(
            "actor_device_id ~ '^[0-9a-f]{64}$'",
            name="ck_incident_event_device_id_format",
        ),
        sa.CheckConstraint(
            "event_hash ~ '^[0-9a-f]{64}$'",
            name="ck_incident_event_hash_format",
        ),
        sa.ForeignKeyConstraint(
            ["sos_id"],
            ["sos_incidents.sos_id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index(
        "ix_incident_events_sos_id",
        "incident_events",
        ["sos_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_incident_events_sos_id", table_name="incident_events")
    op.drop_table("incident_events")
    op.drop_index("ix_sos_incidents_received_at", table_name="sos_incidents")
    op.drop_index("ix_sos_incidents_location", table_name="sos_incidents")
    op.drop_table("sos_incidents")
