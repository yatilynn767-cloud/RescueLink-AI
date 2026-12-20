"""Durable online SOS incident and signed event records."""

from datetime import datetime

from geoalchemy2 import Geometry
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SosIncident(Base):
    __tablename__ = "sos_incidents"

    __table_args__ = (
        CheckConstraint(
            "sos_id ~ '^[0-9a-f]{32}$'",
            name="ck_sos_incident_id_format",
        ),
        CheckConstraint(
            "origin_device_id ~ '^[0-9a-f]{64}$'",
            name="ck_sos_origin_device_id_format",
        ),
        CheckConstraint(
            "input_type = 'one_touch'",
            name="ck_sos_input_type",
        ),
        CheckConstraint(
            "language IN ('my', 'en')",
            name="ck_sos_language",
        ),
        CheckConstraint(
            "assignment_status IN ('unassigned', 'assigned', 'handoff_pending', 'closed')",
            name="ck_sos_assignment_status",
        ),
        CheckConstraint(
            "rescue_status IN ('unconfirmed', 'acknowledged', 'on_the_way', 'rescued')",
            name="ck_sos_rescue_status",
        ),
        CheckConstraint(
            "location_accuracy_m IS NULL OR location_accuracy_m >= 0",
            name="ck_sos_location_accuracy",
        ),
        Index(
            "ix_sos_incidents_location",
            "location",
            postgresql_using="gist",
        ),
    )

    sos_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    origin_device_id: Mapped[str] = mapped_column(String(64), nullable=False)
    input_type: Mapped[str] = mapped_column(String(20), nullable=False)
    language: Mapped[str] = mapped_column(String(8), nullable=False)
    reported_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)
    location = mapped_column(
        Geometry(geometry_type="POINT", srid=4326, spatial_index=False),
        nullable=True,
    )
    location_accuracy_m: Mapped[float | None] = mapped_column(Float, nullable=True)
    location_captured_at_ms: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
    )
    reported_township_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    township_source: Mapped[str | None] = mapped_column(String(20), nullable=True)
    boundary_dataset_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_data: Mapped[dict] = mapped_column(JSONB, nullable=False)
    assignment_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default="unassigned",
    )
    rescue_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default="unconfirmed",
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"

    __table_args__ = (
        CheckConstraint(
            "event_id ~ '^[0-9a-f]{32}$'",
            name="ck_incident_event_id_format",
        ),
        CheckConstraint(
            "actor_device_id ~ '^[0-9a-f]{64}$'",
            name="ck_incident_event_device_id_format",
        ),
        CheckConstraint(
            "event_hash ~ '^[0-9a-f]{64}$'",
            name="ck_incident_event_hash_format",
        ),
    )

    event_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    sos_id: Mapped[str] = mapped_column(
        ForeignKey("sos_incidents.sos_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    actor_device_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_jws: Mapped[str] = mapped_column(Text, nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    reported_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
