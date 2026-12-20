from __future__ import annotations

import math

from dataclasses import dataclass
from enum import Enum

from sqlalchemy import text
from sqlalchemy.orm import Session


class SpatialResolutionError(ValueError):
    pass


class ResolutionStatus(str, Enum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class TownshipResolution:
    status: ResolutionStatus
    township_id: str | None
    township_name: str | None
    dataset_version: str
    candidate_ids: tuple[str, ...]


def validate_coordinates(
    latitude: float,
    longitude: float,
) -> None:

    for name, value, minimum, maximum in (
        ("latitude", latitude, -90, 90),
        ("longitude", longitude, -180, 180),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not minimum <= value <= maximum
            or not math.isfinite(value)
        ):
            raise SpatialResolutionError(
                f"Invalid {name}"
            )


def validate_dataset_version(
    dataset_version: str,
) -> None:

    if (
        not isinstance(dataset_version, str)
        or not dataset_version
        or dataset_version != dataset_version.strip()
        or len(dataset_version) > 200
    ):
        raise SpatialResolutionError(
            "Invalid dataset version"
        )


def resolve_township(
    db: Session,
    *,
    latitude: float,
    longitude: float,
    dataset_version: str,
) -> TownshipResolution:

    validate_coordinates(
        latitude,
        longitude,
    )

    validate_dataset_version(
        dataset_version
    )

    params = {
        "latitude": latitude,
        "longitude": longitude,
        "version": dataset_version,
    }

    rows = db.execute(text("""
        WITH point AS (
            SELECT ST_SetSRID(
                ST_MakePoint(
                    :longitude,
                    :latitude
                ),
                4326
            ) AS geom
        ),
        dataset AS MATERIALIZED (
            SELECT
                township_id,
                name,
                boundary,
                CASE
                    WHEN ST_SRID(boundary) != 4326
                        THEN FALSE
                    WHEN GeometryType(boundary)
                        NOT IN ('POLYGON', 'MULTIPOLYGON')
                        THEN FALSE
                    WHEN ST_IsEmpty(boundary)
                        THEN FALSE
                    ELSE ST_IsValid(boundary)
                END AS valid
            FROM townships
            WHERE dataset_version = :version
        )
        SELECT
            township_id,
            name,
            valid,
            CASE
                WHEN valid THEN ST_Covers(
                    boundary,
                    point.geom
                )
                ELSE FALSE
            END AS matches
        FROM dataset
        CROSS JOIN point
        ORDER BY township_id
    """), params).mappings().all()

    if not rows:
        raise SpatialResolutionError(
            "Requested boundary dataset is unavailable"
        )

    invalid = [
        row["township_id"]
        for row in rows
        if not row["valid"]
    ]

    if invalid:
        raise SpatialResolutionError(
            f"Invalid dataset boundaries: {invalid}"
        )

    matches = [
        row
        for row in rows
        if row["matches"]
    ]

    candidate_ids = tuple(
        row["township_id"]
        for row in matches
    )

    if not matches:
        return TownshipResolution(
            status=ResolutionStatus.UNRESOLVED,
            township_id=None,
            township_name=None,
            dataset_version=dataset_version,
            candidate_ids=(),
        )

    if len(matches) > 1:
        return TownshipResolution(
            status=ResolutionStatus.AMBIGUOUS,
            township_id=None,
            township_name=None,
            dataset_version=dataset_version,
            candidate_ids=candidate_ids,
        )

    match = matches[0]

    return TownshipResolution(
        status=ResolutionStatus.RESOLVED,
        township_id=match["township_id"],
        township_name=match["name"],
        dataset_version=dataset_version,
        candidate_ids=candidate_ids,
    )
