from __future__ import annotations

import hashlib
import json
import math
import os

from dataclasses import dataclass
from sqlalchemy import text
from sqlalchemy.orm import Session


GEOJSON_PATH = "mobile/assets/gis/YGN_TOWNSHIP.geojson"

INDEX_PATH = (
    "mobile/assets/gis/township_index_ygn_v1.json"
)

EXPECTED_VERSION = "ygn-mimu-adm4-2026.12.1"
EXPECTED_COUNT = 45


class GISImportError(ValueError):
    pass


@dataclass(frozen=True)
class GISImportResult:
    total: int
    inserted: int
    skipped: int
    dataset_version: str


def require(condition: bool, message: str) -> None:
    if not condition:
        raise GISImportError(message)


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            f"Duplicate JSON key: {key}"
        )
        result[key] = value

    return result


def reject_constant(value):
    raise GISImportError(
        f"Invalid JSON constant: {value}"
    )


def parse_json(raw: bytes):
    try:
        return json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (UnicodeError, ValueError) as exc:
        raise GISImportError(
            "Invalid dataset JSON"
        ) from exc


def validate_manifest(
    manifest: dict,
    geojson_raw: bytes,
    index_raw: bytes,
) -> None:

    require(
        manifest.get("schema_version") == 1,
        "Unsupported manifest version"
    )

    require(
        manifest.get("authority_verified") is False,
        "Expected unverified candidate dataset"
    )

    require(
        manifest.get("production_import_allowed") is False,
        "Production import is not supported"
    )

    require(
        manifest.get("candidate_dataset_version")
        == EXPECTED_VERSION,
        "Unexpected dataset version"
    )

    require(
        manifest.get("expected_township_count")
        == EXPECTED_COUNT,
        "Unexpected township count"
    )

    commit = manifest.get("source_commit", "")

    require(
        isinstance(commit, str)
        and len(commit) == 40
        and all(c in "0123456789abcdef" for c in commit),
        "Invalid source commit"
    )

    entries = manifest.get("files", [])

    require(
        isinstance(entries, list)
        and len(entries) == 2,
        "Invalid manifest file list"
    )

    files = {
        item["path"]: item
        for item in entries
    }

    require(
        set(files) == {GEOJSON_PATH, INDEX_PATH},
        "Unexpected dataset files"
    )

    for path, raw in (
        (GEOJSON_PATH, geojson_raw),
        (INDEX_PATH, index_raw),
    ):
        entry = files[path]

        require(
            len(raw) == entry.get("size_bytes"),
            f"File size mismatch: {path}"
        )

        require(
            hashlib.sha256(raw).hexdigest()
            == entry.get("sha256"),
            f"SHA-256 mismatch: {path}"
        )


def validate_geometry(geometry: dict) -> None:

    require(
        isinstance(geometry, dict),
        "Invalid geometry object"
    )

    require(
        geometry.get("type") == "MultiPolygon",
        "Expected MultiPolygon geometry"
    )

    polygons = geometry.get("coordinates")

    require(
        isinstance(polygons, list) and bool(polygons),
        "Empty MultiPolygon"
    )

    for polygon in polygons:

        require(
            isinstance(polygon, list) and bool(polygon),
            "Empty polygon"
        )

        for ring in polygon:

            require(
                isinstance(ring, list)
                and len(ring) >= 4,
                "Invalid polygon ring"
            )

            require(
                ring[0] == ring[-1],
                "Polygon ring is not closed"
            )

            for point in ring:

                require(
                    isinstance(point, list)
                    and len(point) == 2,
                    "Expected two-dimensional coordinates"
                )

                lon, lat = point

                require(
                    all(
                        isinstance(v, (int, float))
                        and not isinstance(v, bool)
                        and math.isfinite(v)
                        for v in point
                    ),
                    "Invalid coordinate value"
                )

                require(
                    -180 <= lon <= 180
                    and -90 <= lat <= 90,
                    "Coordinate out of range"
                )


def load_dataset(
    manifest: dict,
    geojson_raw: bytes,
    index_raw: bytes,
) -> list[dict]:

    validate_manifest(
        manifest,
        geojson_raw,
        index_raw,
    )

    geo = parse_json(geojson_raw)
    index = parse_json(index_raw)

    require(
        geo.get("type") == "FeatureCollection",
        "Expected GeoJSON FeatureCollection"
    )

    require(
        index.get("snapshot_version") == EXPECTED_VERSION,
        "Township index version mismatch"
    )

    features = geo.get("features", [])

    require(
        isinstance(features, list)
        and len(features) == EXPECTED_COUNT,
        "Unexpected number of township features"
    )

    records = []
    seen = set()

    for feature in features:

        props = feature.get("properties") or {}

        township_id = props.get("TS_PCODE")
        name = props.get("TS")
        geometry = feature.get("geometry")

        require(
            isinstance(township_id, str)
            and bool(township_id)
            and township_id == township_id.strip(),
            "Invalid township ID"
        )

        require(
            township_id not in seen,
            f"Duplicate township ID: {township_id}"
        )

        require(
            isinstance(name, str) and bool(name.strip()),
            f"Missing township name: {township_id}"
        )

        validate_geometry(geometry)

        seen.add(township_id)

        records.append({
            "township_id": township_id,
            "name": name,
            "geometry": json.dumps(
                geometry,
                allow_nan=False,
                separators=(",", ":"),
            ),
        })

    index_records = index.get("townships", [])

    index_ids = [
        item["township_id"]
        for item in index_records
    ]

    require(
        len(index_ids) == EXPECTED_COUNT,
        "Unexpected index township count"
    )

    require(
        len(index_ids) == len(set(index_ids)),
        "Duplicate township index ID"
    )

    require(
        set(index_ids) == seen,
        "GeoJSON and index IDs do not match"
    )

    for item in index_records:

        township_id = item["township_id"]
        neighbors = item.get("neighbors", [])

        require(
            isinstance(neighbors, list),
            "Invalid neighbor list"
        )

        require(
            township_id not in neighbors,
            "Self-referencing township neighbor"
        )

        require(
            set(neighbors).issubset(seen),
            "Unknown neighboring township"
        )

    return sorted(
        records,
        key=lambda item: item["township_id"],
    )


def import_candidate_dataset(
    db: Session,
    *,
    manifest: dict,
    geojson_raw: bytes,
    index_raw: bytes,
) -> GISImportResult:

    require(
        os.environ.get("APP_ENV") == "testing",
        "GIS candidate import requires testing environment"
    )

    require(
        os.environ.get("DATABASE_NAME") == "rescuelink_test",
        "Unsafe database configuration"
    )

    require(
        not db.in_transaction(),
        "Importer requires a fresh database session"
    )

    records = load_dataset(
        manifest,
        geojson_raw,
        index_raw,
    )

    source = (
        "unverified-candidate:rescue_match:"
        + manifest["source_commit"]
        + ":sha256:"
        + hashlib.sha256(geojson_raw).hexdigest()
    )

    inserted = 0
    skipped = 0

    with db.begin():

        database = db.execute(
            text("SELECT current_database()")
        ).scalar_one()

        require(
            database == "rescuelink_test",
            "Unsafe actual database"
        )

        db.execute(text("""
            SET LOCAL lock_timeout = '10s'
        """))

        db.execute(text("""
            SELECT pg_advisory_xact_lock(
                hashtextextended(
                    'rescuelink:gis-import:v1', 0
                )
            )
        """))

        db.execute(text("""
            LOCK TABLE townships
            IN SHARE ROW EXCLUSIVE MODE
        """))

        db.execute(text("""
            CREATE TEMP TABLE gis_import_stage (
                township_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                geom geometry(MultiPolygon, 4326)
                    NOT NULL
            ) ON COMMIT DROP
        """))

        for record in records:

            db.execute(text("""
                INSERT INTO gis_import_stage (
                    township_id, name, geom
                )
                VALUES (
                    :township_id,
                    :name,
                    ST_SetSRID(
                        ST_GeomFromGeoJSON(:geometry),
                        4326
                    )
                )
            """), record)

        invalid = db.execute(text("""
            SELECT township_id
            FROM gis_import_stage
            WHERE NOT ST_IsValid(geom)
               OR ST_IsEmpty(geom)
               OR ST_SRID(geom) != 4326
        """)).scalars().all()

        require(
            not invalid,
            f"Invalid geometries: {invalid}"
        )

        overlaps = db.execute(text("""
            SELECT a.township_id, b.township_id
            FROM gis_import_stage a
            JOIN gis_import_stage b
              ON a.township_id < b.township_id
             AND a.geom && b.geom
            WHERE ST_Relate(
                a.geom, b.geom, '2********'
            )
        """)).all()

        require(
            not overlaps,
            f"Overlapping township interiors: {overlaps}"
        )

        conflicts = db.execute(text("""
            SELECT s.township_id
            FROM gis_import_stage s
            JOIN townships t
              ON t.township_id = s.township_id
            WHERE NOT (
                t.name = s.name
                AND t.dataset_version = :version
                AND t.source = :source
                AND ST_AsEWKB(t.boundary)
                    = ST_AsEWKB(s.geom)
            )
        """), {
            "version": EXPECTED_VERSION,
            "source": source,
        }).scalars().all()

        require(
            not conflicts,
            f"Existing township conflicts: {conflicts}"
        )

        skipped = db.execute(text("""
            SELECT COUNT(*)
            FROM gis_import_stage s
            JOIN townships t
              ON t.township_id = s.township_id
        """)).scalar_one()

        result = db.execute(text("""
            INSERT INTO townships (
                township_id,
                name,
                boundary,
                dataset_version,
                source
            )
            SELECT
                s.township_id,
                s.name,
                s.geom,
                :version,
                :source
            FROM gis_import_stage s
            WHERE NOT EXISTS (
                SELECT 1
                FROM townships t
                WHERE t.township_id = s.township_id
            )
        """), {
            "version": EXPECTED_VERSION,
            "source": source,
        })

        inserted = result.rowcount

        require(
            inserted + skipped == EXPECTED_COUNT,
            "Unexpected import result"
        )

    return GISImportResult(
        total=EXPECTED_COUNT,
        inserted=inserted,
        skipped=skipped,
        dataset_version=EXPECTED_VERSION,
    )
