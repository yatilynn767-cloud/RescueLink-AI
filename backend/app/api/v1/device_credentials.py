from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.dependencies import (
    Database,
    MemberPrincipal,
    get_current_member,
)

from backend.app.services.credential_retrieval import (
    CredentialRetrievalService,
)

router = APIRouter(
    prefix="/team/devices",
    tags=["Device Credentials"],
)


CurrentMember = Annotated[
    MemberPrincipal,
    Depends(get_current_member),
]


@router.get("/{device_id}/credential")
def get_device_credential(
    device_id: str,
    db: Database,
    member: CurrentMember,
    response: Response,
) -> dict:

    response.headers["Cache-Control"] = "no-store"

    service = CredentialRetrievalService(db=db)

    return service.get_current_credential(
        authenticated_member_id=member.member_id,
        authorized_team_id=member.team_id,
        device_id=device_id,
    )
