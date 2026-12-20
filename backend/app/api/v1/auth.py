
from typing import Annotated

from fastapi import APIRouter, Depends

from app.api.dependencies import (
    Database,
    CurrentSession,
    AdminPrincipal,
    MemberPrincipal,
    get_current_admin,
    get_current_member,
)
from app.core.rate_limit import (
    limit_login,
    limit_refresh,
)
from app.schemas.auth import (
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    LogoutResponse,
)
from app.services.auth import (
    login_admin,
    login_member,
    refresh_session,
    logout_session,
)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


@router.post(
    "/admin/login",
    response_model=TokenResponse,
    dependencies=[Depends(limit_login)],
)
def admin_login(
    request: LoginRequest,
    db: Database,
):
    return login_admin(
        db,
        str(request.email),
        request.password,
    )


@router.post(
    "/member/login",
    response_model=TokenResponse,
    dependencies=[Depends(limit_login)],
)
def member_login(
    request: LoginRequest,
    db: Database,
):
    return login_member(
        db,
        str(request.email),
        request.password,
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(limit_refresh)],
)
def refresh(
    request: RefreshRequest,
    db: Database,
):
    return refresh_session(
        db,
        request.refresh_token,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
)
def logout(
    db: Database,
    session: CurrentSession,
):
    logout_session(db, session)

    return LogoutResponse()


@router.get("/admin/me")
def admin_profile(
    admin: Annotated[
        AdminPrincipal,
        Depends(get_current_admin),
    ],
):
    return {
        "admin_id": str(admin.admin_id),
        "role": admin.role,
    }


@router.get("/member/me")
def member_profile(
    member: Annotated[
        MemberPrincipal,
        Depends(get_current_member),
    ],
):
    return {
        "member_id": str(member.member_id),
        "team_id": str(member.team_id),
        "role": member.role,
    }
