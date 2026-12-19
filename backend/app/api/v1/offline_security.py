from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    Header,
    Response,
)

from fastapi.responses import JSONResponse

from app.api.dependencies import Database

from app.core.errors import APIError

from backend.app.crypto.root_configuration import (
    load_trusted_root,
    RootConfigurationError,
)

from backend.app.services.offline_snapshot_reader import (
    OfflineSnapshotReader,
)

router = APIRouter(
    prefix="/offline",
    tags=["Offline Security"],
)


def get_snapshot_reader(
    db: Database,
) -> OfflineSnapshotReader:

    try:

        trusted_root = load_trusted_root()

    except RootConfigurationError as error:

        raise APIError(
            503,
            "TRUST_UNAVAILABLE",
            "Trusted root is unavailable",
        ) from error

    return OfflineSnapshotReader(
        db,
        trusted_root,
    )


SnapshotReader = Annotated[
    OfflineSnapshotReader,
    Depends(get_snapshot_reader),
]


def etag_matches(
    header: str | None,
    etag: str,
) -> bool:

    if not header:
        return False

    for value in header.split(","):

        value = value.strip()

        if value == "*":
            return True

        if value.startswith("W/"):
            value = value[2:]

        if value == etag:
            return True

    return False


def snapshot_response(
    reader: OfflineSnapshotReader,
    *,
    snapshot_type: str,
    if_none_match: str | None,
):

    try:

        snapshot = reader.read(snapshot_type)

    except (ValueError, UnicodeError) as error:

        raise APIError(
            503,
            "SNAPSHOT_UNAVAILABLE",
            "Valid signed snapshot is unavailable",
        ) from error

    headers = {
        "ETag": snapshot.etag,
        "Cache-Control": "no-cache, must-revalidate",
    }

    if etag_matches(
        if_none_match,
        snapshot.etag,
    ):

        return Response(
            status_code=304,
            headers=headers,
        )

    return JSONResponse(
        content={
            snapshot.field: snapshot.token,
        },
        headers=headers,
    )


@router.get("/trust")
def get_trust(
    reader: SnapshotReader,
    if_none_match: Annotated[
        str | None,
        Header(),
    ] = None,
):

    return snapshot_response(
        reader,
        snapshot_type="trust",
        if_none_match=if_none_match,
    )


@router.get("/revocations")
def get_revocations(
    reader: SnapshotReader,
    if_none_match: Annotated[
        str | None,
        Header(),
    ] = None,
):

    return snapshot_response(
        reader,
        snapshot_type="revocation",
        if_none_match=if_none_match,
    )


@router.get("/team-directory")
def get_team_directory(
    reader: SnapshotReader,
    if_none_match: Annotated[
        str | None,
        Header(),
    ] = None,
):

    return snapshot_response(
        reader,
        snapshot_type="directory",
        if_none_match=if_none_match,
    )
