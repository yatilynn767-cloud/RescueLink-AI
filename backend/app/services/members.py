from app.services.list_queries import page
from sqlalchemy import or_
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError
from app.core.security import hash_password

from app.models.administration import TeamMember

from app.repositories.teams import (
    get_team,
    list_team_members,
)

from app.schemas.members import (
    MemberCreateRequest,
    MemberResponse,
    MemberListResponse,
)

from app.services.applications import (
    lock_active_admin,
)

from app.services.teams import (
    require_team_admin_scope,
    get_team_coverage_ids,
)

from app.services.audit import record_audit


def get_admin_team_members(db: Session, admin: AdminPrincipal, team_id: UUID, *, search: str | None = None, is_active: bool | None = None, limit: int | None = None, offset: int = 0) -> MemberListResponse:
    if get_team(db, team_id) is None:
        raise APIError("NOT_FOUND", "Rescue team not found", 404)
    require_team_admin_scope(db, admin, team_id)
    statement = select(TeamMember).where(TeamMember.team_id == team_id)
    if search is not None:
        statement = statement.where(or_(TeamMember.display_name.icontains(search, autoescape=True), TeamMember.email.icontains(search, autoescape=True)))
    if is_active is not None:
        statement = statement.where(TeamMember.is_active.is_(is_active))
    rows, total = page(db, statement, (TeamMember.display_name, TeamMember.member_id), limit, offset)
    require_team_admin_scope(db, admin, team_id)
    return MemberListResponse(items=[MemberResponse.model_validate(row) for row in rows], total=total)


def create_team_member(
    db: Session,
    admin: AdminPrincipal,
    team_id: UUID,
    request: MemberCreateRequest,
) -> MemberResponse:

    admin = lock_active_admin(
        db,
        admin,
    )

    team = get_team(
        db,
        team_id,
        for_update=True,
    )

    if team is None:

        raise APIError(
            "NOT_FOUND",
            "Rescue team not found",
            404,
        )

    require_team_admin_scope(
        db,
        admin,
        team_id,
    )

    if team.access_status != "active":

        raise APIError(
            "FORBIDDEN",
            "Rescue team is not active",
            403,
        )

    coverage = get_team_coverage_ids(
        db,
        team_id,
    )

    if not coverage:

        raise APIError(
            "INVALID_TRANSITION",
            "Rescue team has no active coverage",
            409,
        )

    email = str(request.email).strip().lower()

    existing = db.scalar(
        select(TeamMember.member_id)
        .where(
            TeamMember.email == email
        )
    )

    if existing is not None:

        raise APIError(
            "INVALID_TRANSITION",
            "Member email is already registered",
            409,
        )

    member = TeamMember(
        team_id=team_id,
        email=email,
        display_name=request.display_name,
        password_hash=hash_password(
            request.password.get_secret_value()
        ),
        role=request.role,
        is_active=True,
    )

    try:

        db.add(member)
        db.flush()

    except IntegrityError as error:

        db.rollback()

        if getattr(
            error.orig,
            "sqlstate",
            None,
        ) == "23505":

            raise APIError(
                "INVALID_TRANSITION",
                "Member account already exists",
                409,
            ) from None

        raise

    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.admin_id,
        action="TEAM_MEMBER_CREATED",
        target_type="team_member",
        target_id=str(member.member_id),
        metadata={
            "team_id": str(team_id),
            "role": member.role,
        },
    )

    response = MemberResponse.model_validate(
        member
    )

    db.commit()

    return response
