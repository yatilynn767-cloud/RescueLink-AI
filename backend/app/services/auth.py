
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import APIError
from app.core.security import (
    hash_password,
    verify_password,
    generate_refresh_token,
    hash_refresh_token,
    create_access_token,
)
from app.models.administration import (
    AdminUser,
    AuthSession,
    RescueTeam,
    TeamMember,
)
from app.models.authentication import UsedRefreshToken
from app.schemas.auth import TokenResponse
from app.services.audit import record_audit


DUMMY_PASSWORD_HASH = hash_password(
    generate_refresh_token()
)


def invalid_credentials():
    return APIError(
        "UNAUTHENTICATED",
        "Invalid credentials or inactive account",
        401,
    )


def session_identity(session: AuthSession):

    if session.admin_id is not None:
        return "admin", session.admin_id

    return "member", session.member_id


def audit_session(
    db: Session,
    session: AuthSession,
    action: str,
    reason: str | None = None,
) -> None:

    account_type, account_id = session_identity(
        session
    )

    record_audit(
        db,
        actor_type=account_type,
        actor_id=account_id,
        action=action,
        target_type="auth_session",
        target_id=str(session.session_id),
        reason=reason,
    )


def build_token_response(
    session: AuthSession,
    refresh_token: str,
) -> TokenResponse:

    settings = get_settings()

    account_type, account_id = session_identity(
        session
    )

    access_token = create_access_token(
        account_id=account_id,
        account_type=account_type,
        session_id=session.session_id,
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=(
            settings.auth_access_token_minutes * 60
        ),
    )


def create_session(
    db: Session,
    account_id: UUID,
    account_type: str,
) -> TokenResponse:

    if account_type not in {"admin", "member"}:
        raise ValueError("Invalid account type")

    settings = get_settings()
    now = datetime.now(timezone.utc)

    refresh_token = generate_refresh_token()

    session = AuthSession(
        admin_id=(
            account_id
            if account_type == "admin"
            else None
        ),
        member_id=(
            account_id
            if account_type == "member"
            else None
        ),
        refresh_token_hash=hash_refresh_token(
            refresh_token
        ),
        created_at=now,
        expires_at=now + timedelta(
            days=settings.auth_refresh_token_days
        ),
    )

    db.add(session)
    db.flush()

    response = build_token_response(
        session,
        refresh_token,
    )

    audit_session(
        db,
        session,
        "AUTH_LOGIN",
    )

    db.commit()

    return response


def login_admin(
    db: Session,
    email: str,
    password: str,
) -> TokenResponse:

    admin = db.scalar(
        select(AdminUser)
        .where(
            AdminUser.email == email.strip().lower()
        )
        .with_for_update()
    )

    password_valid = verify_password(
        password,
        admin.password_hash
        if admin is not None
        else DUMMY_PASSWORD_HASH,
    )

    if (
        admin is None
        or not password_valid
        or not admin.is_active
    ):
        raise invalid_credentials()

    return create_session(
        db,
        admin.admin_id,
        "admin",
    )


def login_member(
    db: Session,
    email: str,
    password: str,
) -> TokenResponse:

    normalized_email = email.strip().lower()

    identity = db.execute(
        select(
            TeamMember.member_id,
            TeamMember.team_id,
        ).where(
            TeamMember.email == normalized_email
        )
    ).one_or_none()

    if identity is None:
        verify_password(password, DUMMY_PASSWORD_HASH)
        raise invalid_credentials()

    team = db.scalar(
        select(RescueTeam)
        .where(
            RescueTeam.team_id == identity.team_id
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    member = db.scalar(
        select(TeamMember)
        .where(
            TeamMember.member_id == identity.member_id
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    password_valid = verify_password(
        password,
        member.password_hash
        if member is not None
        else DUMMY_PASSWORD_HASH,
    )

    if (
        member is None
        or not password_valid
        or not member.is_active
        or member.email != normalized_email
        or member.team_id != identity.team_id
        or team is None
        or team.access_status != "active"
    ):
        raise invalid_credentials()

    return create_session(
        db,
        member.member_id,
        "member",
    )


def detect_refresh_replay(
    db: Session,
    token_hash: str,
) -> None:

    used_token = db.scalar(
        select(UsedRefreshToken).where(
            UsedRefreshToken.token_hash
            == token_hash
        )
    )

    if used_token is None:
        return

    session = db.scalar(
        select(AuthSession)
        .where(
            AuthSession.session_id
            == used_token.session_id
        )
        .with_for_update()
        .execution_options(
            populate_existing=True
        )
    )

    if (
        session is not None
        and session.revoked_at is None
    ):

        session.revoked_at = datetime.now(
            timezone.utc
        )

        audit_session(
            db,
            session,
            "AUTH_REFRESH_REPLAY",
            reason="Previously used refresh token presented",
        )

        db.commit()


def refresh_session(
    db: Session,
    refresh_token: str,
) -> TokenResponse:

    token_hash = hash_refresh_token(
        refresh_token
    )

    session = db.scalar(
        select(AuthSession)
        .where(
            AuthSession.refresh_token_hash
            == token_hash
        )
        .with_for_update()
        .execution_options(
            populate_existing=True
        )
    )

    if session is None:

        detect_refresh_replay(
            db,
            token_hash,
        )

        raise invalid_credentials()

    now = datetime.now(timezone.utc)

    if (
        session.revoked_at is not None
        or session.expires_at <= now
    ):
        raise invalid_credentials()

    if session.admin_id is not None:

        admin = db.get(
            AdminUser,
            session.admin_id,
            populate_existing=True,
        )

        if admin is None or not admin.is_active:
            raise invalid_credentials()

    else:

        member = db.get(
            TeamMember,
            session.member_id,
            populate_existing=True,
        )

        if member is None or not member.is_active:
            raise invalid_credentials()

        team = db.get(
            RescueTeam,
            member.team_id,
            populate_existing=True,
        )

        if (
            team is None
            or team.access_status != "active"
        ):
            raise invalid_credentials()

    db.add(
        UsedRefreshToken(
            session_id=session.session_id,
            token_hash=token_hash,
        )
    )

    new_refresh_token = generate_refresh_token()

    session.refresh_token_hash = hash_refresh_token(
        new_refresh_token
    )

    response = build_token_response(
        session,
        new_refresh_token,
    )

    audit_session(
        db,
        session,
        "AUTH_REFRESH",
    )

    db.commit()

    return response


def logout_session(
    db: Session,
    session: AuthSession,
) -> None:

    locked_session = db.scalar(
        select(AuthSession)
        .where(
            AuthSession.session_id
            == session.session_id
        )
        .with_for_update()
        .execution_options(
            populate_existing=True
        )
    )

    if (
        locked_session is not None
        and locked_session.revoked_at is None
    ):

        locked_session.revoked_at = datetime.now(
            timezone.utc
        )

        audit_session(
            db,
            locked_session,
            "AUTH_LOGOUT",
        )

    db.commit()
