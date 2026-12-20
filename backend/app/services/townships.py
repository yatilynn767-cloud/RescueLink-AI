
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.models.administration import Township


def list_townships(
    db: Session,
) -> list[Township]:

    statement = select(Township).order_by(
        Township.name,
        Township.township_id,
    )

    return list(
        db.scalars(statement).all()
    )


def get_township(
    db: Session,
    township_id: str,
) -> Township:

    township = db.get(
        Township,
        township_id,
    )

    if township is None:

        raise APIError(
            "NOT_FOUND",
            "Township not found",
            404,
        )

    return township


def validate_township_ids(
    db: Session,
    township_ids: Sequence[str],
) -> tuple[str, ...]:

    requested = list(township_ids)

    if not requested:

        raise APIError(
            "INVALID_REQUEST",
            "At least one township is required",
            400,
        )

    if any(
        not value or value != value.strip()
        for value in requested
    ):

        raise APIError(
            "INVALID_REQUEST",
            "Invalid township ID",
            400,
        )

    if len(requested) != len(set(requested)):

        raise APIError(
            "INVALID_REQUEST",
            "Duplicate township IDs are not allowed",
            400,
        )

    existing = set(
        db.scalars(
            select(Township.township_id)
            .where(
                Township.township_id.in_(
                    requested
                )
            )
        ).all()
    )

    if existing != set(requested):

        raise APIError(
            "INVALID_REQUEST",
            "One or more township IDs are unknown",
            400,
        )

    return tuple(sorted(requested))


def validate_approved_coverage(
    db: Session,
    requested_township_ids: Sequence[str],
    approved_township_ids: Sequence[str],
) -> tuple[str, ...]:

    approved = validate_township_ids(
        db,
        approved_township_ids,
    )

    requested = set(
        requested_township_ids
    )

    if not set(approved).issubset(requested):

        raise APIError(
            "INVALID_REQUEST",
            "Approved coverage must be within requested coverage",
            400,
        )

    return approved
