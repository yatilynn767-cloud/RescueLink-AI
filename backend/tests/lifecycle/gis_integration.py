from __future__ import annotations

import os
import uuid

from pathlib import Path

import pytest

from sqlalchemy import text

from app.db.session import SessionLocal

from app.services.gis_import import (
    EXPECTED_COUNT,
    EXPECTED_VERSION,
    GISImportError,
    import_candidate_dataset,
    parse_json,
)

from app.services.spatial_resolution import (
    ResolutionStatus,
    SpatialResolutionError,
    resolve_township,
)


pytestmark = pytest.mark.skipif(
    os.environ.get("RESCUELINK_DOCKER_TEST") != "1"
    or os.environ.get("APP_ENV") != "testing"
    or os.environ.get("DATABASE_NAME") != "rescuelink_test",
    reason="Requires isolated GIS test database",
)


DATASET_DIR = Path("/gis-candidate")


@pytest.fixture(scope="module", autouse=True)
def verify_database():

    with SessionLocal() as db:

        database = db.execute(
            text("SELECT current_database()")
        ).scalar_one()

        assert database == "rescuelink_test"


@pytest.fixture(scope="module")
def dataset():

    return {
        "manifest": parse_json(
            (DATASET_DIR / "manifest.json").read_bytes()
        ),
        "geojson_raw": (
            DATASET_DIR / "YGN_TOWNSHIP.geojson"
        ).read_bytes(),
        "index_raw": (
            DATASET_DIR / "township_index_ygn_v1.json"
        ).read_bytes(),
    }


def import_data(dataset):

    with SessionLocal() as db:
        return import_candidate_dataset(
            db,
            **dataset,
        )


def read_records():

    with SessionLocal() as db:

        return db.execute(text("""
            SELECT
                township_id,
                name,
                dataset_version,
                source,
                updated_at,
                ST_AsEWKB(boundary) AS geometry
            FROM townships
            ORDER BY township_id
        """)).all()


def insert_boundary(
    township_id,
    name,
    version,
    wkt,
    srid=4326,
):

    with SessionLocal.begin() as db:

        db.execute(text("""
            INSERT INTO townships (
                township_id,
                name,
                boundary,
                dataset_version,
                source
            )
            VALUES (
                :id,
                :name,
                ST_GeomFromText(:wkt, :srid),
                :version,
                'gis-integration-test'
            )
        """), {
            "id": township_id,
            "name": name,
            "wkt": wkt,
            "version": version,
            "srid": srid,
        })


@pytest.fixture
def synthetic_version():

    version = "gis-test-" + uuid.uuid4().hex

    yield version

    with SessionLocal.begin() as db:

        db.execute(text("""
            DELETE FROM townships
            WHERE dataset_version = :version
              AND source = 'gis-integration-test'
        """), {"version": version})


@pytest.fixture(scope="module")
def imported_dataset(dataset):

    before = read_records()

    existing_id = "GIS-PRESERVE-" + uuid.uuid4().hex

    insert_boundary(
        existing_id,
        "Existing Township",
        "preservation-test-v1",
        "POLYGON((0 0,1 0,1 1,0 1,0 0))",
    )

    preserved = read_records()

    first = import_data(dataset)

    assert first.total == EXPECTED_COUNT
    assert first.inserted == EXPECTED_COUNT
    assert first.skipped == 0

    after = read_records()

    assert len(after) == len(before) + 46

    after_by_id = {
        row.township_id: row
        for row in after
    }

    for row in preserved:
        assert after_by_id[row.township_id] == row

    return dataset


def test_first_import(imported_dataset):

    with SessionLocal() as db:

        count = db.execute(text("""
            SELECT COUNT(*)
            FROM townships
            WHERE dataset_version = :version
        """), {
            "version": EXPECTED_VERSION
        }).scalar_one()

        assert count == EXPECTED_COUNT


def test_duplicate_import(imported_dataset):

    before = read_records()

    result = import_data(imported_dataset)

    assert result.inserted == 0
    assert result.skipped == EXPECTED_COUNT
    assert read_records() == before


def test_existing_record_preserved(imported_dataset):

    with SessionLocal() as db:

        count = db.execute(text("""
            SELECT COUNT(*)
            FROM townships
            WHERE dataset_version = 'preservation-test-v1'
              AND name = 'Existing Township'
        """)).scalar_one()

        assert count == 1


def test_modified_dataset_rejected(imported_dataset):

    before = read_records()

    modified = dict(imported_dataset)

    modified["geojson_raw"] += b" "

    with pytest.raises(GISImportError):
        import_data(modified)

    assert read_records() == before


def test_conflicting_record_rejected(imported_dataset):

    with SessionLocal.begin() as db:

        original = db.execute(text("""
            SELECT township_id, name, updated_at
            FROM townships
            WHERE dataset_version = :version
            ORDER BY township_id
            LIMIT 1
        """), {
            "version": EXPECTED_VERSION
        }).one()

        db.execute(text("""
            UPDATE townships
            SET name = 'Conflicting Name'
            WHERE township_id = :id
        """), {
            "id": original.township_id
        })

    try:

        before = read_records()

        with pytest.raises(
            GISImportError,
            match="Existing township conflicts",
        ):
            import_data(imported_dataset)

        assert read_records() == before

    finally:

        with SessionLocal.begin() as db:

            db.execute(text("""
                UPDATE townships
                SET name = :name,
                    updated_at = :updated_at
                WHERE township_id = :id
            """), {
                "id": original.township_id,
                "name": original.name,
                "updated_at": original.updated_at,
            })


def test_all_45_township_locations(imported_dataset):

    with SessionLocal() as db:

        points = db.execute(text("""
            SELECT
                township_id,
                ST_X(
                    ST_PointOnSurface(boundary)
                ) AS longitude,
                ST_Y(
                    ST_PointOnSurface(boundary)
                ) AS latitude
            FROM townships
            WHERE dataset_version = :version
            ORDER BY township_id
        """), {
            "version": EXPECTED_VERSION
        }).all()

        assert len(points) == EXPECTED_COUNT

        for point in points:

            result = resolve_township(
                db,
                latitude=point.latitude,
                longitude=point.longitude,
                dataset_version=EXPECTED_VERSION,
            )

            assert result.status == ResolutionStatus.RESOLVED
            assert result.township_id == point.township_id


def test_outside_yangon(imported_dataset):

    with SessionLocal() as db:

        result = resolve_township(
            db,
            latitude=0,
            longitude=0,
            dataset_version=EXPECTED_VERSION,
        )

        assert result.status == ResolutionStatus.UNRESOLVED
        assert result.township_id is None


def test_unknown_dataset():

    with SessionLocal() as db:

        with pytest.raises(
            SpatialResolutionError,
            match="unavailable",
        ):

            resolve_township(
                db,
                latitude=16.84,
                longitude=96.15,
                dataset_version=uuid.uuid4().hex,
            )


def test_shared_boundary_is_ambiguous(synthetic_version):

    first = uuid.uuid4().hex
    second = uuid.uuid4().hex

    insert_boundary(
        first,
        "Township A",
        synthetic_version,
        "POLYGON((0 0,1 0,1 1,0 1,0 0))",
    )

    insert_boundary(
        second,
        "Township B",
        synthetic_version,
        "POLYGON((1 0,2 0,2 1,1 1,1 0))",
    )

    with SessionLocal() as db:

        result = resolve_township(
            db,
            latitude=0.5,
            longitude=1,
            dataset_version=synthetic_version,
        )

        assert result.status == ResolutionStatus.AMBIGUOUS
        assert result.township_id is None

        assert set(result.candidate_ids) == {
            first,
            second,
        }


def test_invalid_geometry_rejected(synthetic_version):

    insert_boundary(
        uuid.uuid4().hex,
        "Invalid Polygon",
        synthetic_version,
        "POLYGON((0 0,1 1,1 0,0 1,0 0))",
    )

    with SessionLocal() as db:

        with pytest.raises(
            SpatialResolutionError,
            match="Invalid dataset boundaries",
        ):

            resolve_township(
                db,
                latitude=0.5,
                longitude=0.5,
                dataset_version=synthetic_version,
            )


def test_wrong_srid_rejected(synthetic_version):

    insert_boundary(
        uuid.uuid4().hex,
        "Wrong SRID",
        synthetic_version,
        "POLYGON((0 0,1 0,1 1,0 1,0 0))",
        srid=3857,
    )

    with SessionLocal() as db:

        with pytest.raises(
            SpatialResolutionError,
            match="Invalid dataset boundaries",
        ):

            resolve_township(
                db,
                latitude=0.5,
                longitude=0.5,
                dataset_version=synthetic_version,
            )


def test_polygon_hole(synthetic_version):

    township_id = uuid.uuid4().hex

    insert_boundary(
        township_id,
        "Polygon With Hole",
        synthetic_version,
        "POLYGON((0 0,4 0,4 4,0 4,0 0),"
        "(1 1,1 3,3 3,3 1,1 1))",
    )

    with SessionLocal() as db:

        inside = resolve_township(
            db,
            latitude=0.5,
            longitude=0.5,
            dataset_version=synthetic_version,
        )

        hole = resolve_township(
            db,
            latitude=2,
            longitude=2,
            dataset_version=synthetic_version,
        )

        assert inside.township_id == township_id
        assert hole.status == ResolutionStatus.UNRESOLVED
