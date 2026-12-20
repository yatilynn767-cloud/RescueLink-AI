
from datetime import datetime
from uuid import UUID, uuid4

from geoalchemy2 import Geometry
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )


# 1. Administrator accounts

class AdminUser(TimestampMixin, Base):
    __tablename__ = "admin_users"

    __table_args__ = (
        CheckConstraint(
            "role IN ('super_admin', 'regional_admin')",
            name="ck_admin_role",
        ),
    )

    admin_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    email: Mapped[str] = mapped_column(
        String(320), unique=True
    )
    password_hash: Mapped[str] = mapped_column(Text)
    display_name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(32))
    is_active: Mapped[bool] = mapped_column(
        Boolean, server_default=text("true")
    )


# 2. Township boundaries

class Township(Base):
    __tablename__ = "townships"

    township_id: Mapped[str] = mapped_column(
        Text, primary_key=True
    )
    name: Mapped[str] = mapped_column(Text)

    boundary = mapped_column(
        Geometry(
            geometry_type="GEOMETRY",
            srid=-1,
            spatial_index=True,
        ),
        nullable=False,
    )

    dataset_version: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(Text)

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )


# 3. Administrator township scope

class AdminTownshipScope(Base):
    __tablename__ = "admin_township_scopes"

    admin_id: Mapped[UUID] = mapped_column(
        ForeignKey("admin_users.admin_id"),
        primary_key=True,
    )
    township_id: Mapped[str] = mapped_column(
        ForeignKey("townships.township_id"),
        primary_key=True,
        index=True,
    )
    granted_by: Mapped[UUID] = mapped_column(
        ForeignKey("admin_users.admin_id")
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


# 4. Team applications

class TeamApplication(Base):
    __tablename__ = "team_applications"

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="ck_application_status",
        ),
    )

    application_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    organization_name: Mapped[str] = mapped_column(Text)
    contact_person: Mapped[str] = mapped_column(Text)
    contact_email: Mapped[str] = mapped_column(Text)
    contact_phone: Mapped[str] = mapped_column(Text)

    status: Mapped[str] = mapped_column(
        String(20),
        server_default="pending",
        index=True,
    )

    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )


# 5. Requested township coverage

class ApplicationTownship(Base):
    __tablename__ = "application_townships"

    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_applications.application_id"),
        primary_key=True,
    )
    township_id: Mapped[str] = mapped_column(
        ForeignKey("townships.township_id"),
        primary_key=True,
        index=True,
    )


# 6. Approved rescue teams

class RescueTeam(TimestampMixin, Base):
    __tablename__ = "rescue_teams"

    __table_args__ = (
        CheckConstraint(
            "access_status IN ('active', 'suspended', 'revoked')",
            name="ck_team_access_status",
        ),
        CheckConstraint(
            "availability IN ('available', 'unavailable', 'unknown')",
            name="ck_team_availability",
        ),
        CheckConstraint(
            "jsonb_typeof(resources) = 'array'",
            name="ck_team_resources_array",
        ),
    )

    team_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_applications.application_id"),
        unique=True,
    )
    organization_name: Mapped[str] = mapped_column(Text)

    access_status: Mapped[str] = mapped_column(
        String(20), server_default="active", index=True
    )
    availability: Mapped[str] = mapped_column(
        String(20), server_default="unknown"
    )
    availability_reported_at: Mapped[datetime | None] = (
        mapped_column(DateTime(timezone=True))
    )
    resources: Mapped[list] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb")
    )


# 7. Application review history

class TeamVerificationReview(Base):
    __tablename__ = "team_verification_reviews"

    __table_args__ = (
        CheckConstraint(
            "decision IN ('approved', 'rejected')",
            name="ck_review_decision",
        ),
        CheckConstraint(
            "jsonb_typeof(approved_township_ids) = 'array'",
            name="ck_review_coverage_array",
        ),
    )

    review_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("team_applications.application_id"),
        index=True,
    )
    admin_id: Mapped[UUID] = mapped_column(
        ForeignKey("admin_users.admin_id"),
        index=True,
    )
    decision: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)

    approved_township_ids: Mapped[list] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb")
    )

    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


# 8. Approved rescue team coverage

class TeamCoverage(Base):
    __tablename__ = "team_coverage"

    team_id: Mapped[UUID] = mapped_column(
        ForeignKey("rescue_teams.team_id"),
        primary_key=True,
    )
    township_id: Mapped[str] = mapped_column(
        ForeignKey("townships.township_id"),
        primary_key=True,
        index=True,
    )
    approved_by: Mapped[UUID] = mapped_column(
        ForeignKey("admin_users.admin_id")
    )
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, server_default=text("true")
    )


# 9. Rescue team member accounts

class TeamMember(TimestampMixin, Base):
    __tablename__ = "team_members"

    member_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    team_id: Mapped[UUID] = mapped_column(
        ForeignKey("rescue_teams.team_id"),
        index=True,
    )
    email: Mapped[str] = mapped_column(
        String(320), unique=True
    )
    password_hash: Mapped[str] = mapped_column(Text)
    display_name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(32))
    is_active: Mapped[bool] = mapped_column(
        Boolean, server_default=text("true")
    )


# 10. Authentication sessions

class AuthSession(Base):
    __tablename__ = "auth_sessions"

    __table_args__ = (
        CheckConstraint(
            "(admin_id IS NOT NULL) <> (member_id IS NOT NULL)",
            name="ck_session_exactly_one_account",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_session_expiry",
        ),
    )

    session_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    admin_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("admin_users.admin_id"),
        index=True,
    )
    member_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("team_members.member_id"),
        index=True,
    )
    refresh_token_hash: Mapped[str] = mapped_column(
        Text, unique=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )


# 11. Audit logs

class AuditLog(Base):
    __tablename__ = "audit_logs"

    audit_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    actor_type: Mapped[str] = mapped_column(String(32))
    actor_id: Mapped[UUID] = mapped_column(Uuid, index=True)
    action: Mapped[str] = mapped_column(String(100))
    target_type: Mapped[str] = mapped_column(String(50))
    target_id: Mapped[str] = mapped_column(Text, index=True)
    reason: Mapped[str | None] = mapped_column(Text)

    event_metadata: Mapped[dict] = mapped_column(
        "metadata",
        JSONB,
        server_default=text("'{}'::jsonb"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )


# 12. Idempotency records

class IdempotencyRecord(Base):
    __tablename__ = "idempotency_records"

    __table_args__ = (
        UniqueConstraint(
            "actor_type",
            "actor_id",
            "operation",
            "idempotency_key",
            name="uq_idempotency_actor_operation_key",
        ),
        CheckConstraint(
            "response_status BETWEEN 100 AND 599",
            name="ck_idempotency_response_status",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_idempotency_expiry",
        ),
    )

    record_id: Mapped[UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid4
    )
    actor_type: Mapped[str] = mapped_column(String(32))
    actor_id: Mapped[UUID] = mapped_column(Uuid)
    operation: Mapped[str] = mapped_column(String(100))
    idempotency_key: Mapped[UUID] = mapped_column(Uuid)
    request_hash: Mapped[str] = mapped_column(String(64))
    response_status: Mapped[int] = mapped_column(Integer)
    response_body: Mapped[dict] = mapped_column(JSONB)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True
    )
