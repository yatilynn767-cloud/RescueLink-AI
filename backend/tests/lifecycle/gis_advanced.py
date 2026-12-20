from __future__ import annotations

import copy
import os
import uuid

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db.session import SessionLocal

from app.services.gis_import import (
    EXPECTED_COUNT,
    EXPECTED_VERSION,
    GISImportError,
    import_candidate_dataset,
    parse_json,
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

        assert db.execute(
            text("SELECT current_database()")
        ).scalar_one() == "rescuelink_test"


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


@pytest.fixture
def missing_candidate(dataset):

    result = import_data(dataset)

    assert result.total == EXPECTED_COUNT

    with SessionLocal.begin() as db:

        original = db.execute(text("""
            SELECT
                township_id,
                name,
                dataset_version,
                source,
                updated_at,
                ST_AsEWKB(boundary) AS geometry
            FROM townships
            WHERE dataset_version = :version
              AND source LIKE 'unverified-candidate:%'
            ORDER BY township_id
            LIMIT 1
        """), {
            "version": EXPECTED_VERSION
        }).mappings().one()

        original = dict(original)

        db.execute(text("""
            DELETE FROM townships
            WHERE township_id = :id
        """), {
            "id": original["township_id"]
        })

    try:
        yield original

    finally:

        with SessionLocal.begin() as db:

            db.execute(text("""
                INSERT INTO townships (
                    township_id,
                    name,
                    dataset_version,
                    source,
                    updated_at,
                    boundary
                )
                VALUES (
                    :township_id,
                    :name,
                    :dataset_version,
                    :source,
                    :updated_at,
                    ST_GeomFromEWKB(:geometry)
                )
                ON CONFLICT (township_id)
                DO UPDATE SET
                    name = EXCLUDED.name,
                    dataset_version = EXCLUDED.dataset_version,
                    source = EXCLUDED.source,
                    updated_at = EXCLUDED.updated_at,
                    boundary = EXCLUDED.boundary
            """), original)


def test_concurrent_duplicate_import(dataset):

    import_data(dataset)

    before = read_records()

    barrier = Barrier(4)

    def worker():

        barrier.wait(timeout=30)

        return import_data(dataset)

    with ThreadPoolExecutor(max_workers=4) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(4)
        ]

        results = [
            future.result(timeout=60)
            for future in futures
        ]

    assert all(
        result.inserted == 0
        and result.skipped == EXPECTED_COUNT
        for result in results
    )

    assert read_records() == before


def test_concurrent_missing_record_import(
    dataset,
    missing_candidate,
):

    before = read_records()

    barrier = Barrier(2)

    def worker():

        barrier.wait(timeout=30)

        return import_data(dataset)

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(2)
        ]

        results = [
            future.result(timeout=60)
            for future in futures
        ]

    assert sorted(
        result.inserted
        for result in results
    ) == [0, 1]

    assert sorted(
        result.skipped
        for result in results
    ) == [44, 45]

    after = read_records()

    assert len(after) == len(before) + 1

    after_by_id = {
        row.township_id: row
        for row in after
    }

    for row in before:

        assert after_by_id[row.township_id] == row


def test_database_failure_rollback(
    dataset,
    missing_candidate,
):

    before = read_records()

    suffix = uuid.uuid4().hex[:12]

    function_name = f"gis_fail_{suffix}"
    trigger_name = f"gis_trigger_{suffix}"

    with SessionLocal.begin() as db:

        db.execute(text(f"""
            CREATE FUNCTION {function_name}()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                IF NEW.source LIKE
                    'unverified-candidate:%'
                THEN
                    RAISE EXCEPTION
                        'Injected GIS insert failure';
                END IF;

                RETURN NEW;
            END;
            $$
        """))

        db.execute(text(f"""
            CREATE TRIGGER {trigger_name}
            AFTER INSERT ON townships
            FOR EACH ROW
            EXECUTE FUNCTION {function_name}()
        """))

    try:

        with SessionLocal() as db:

            with pytest.raises(
                DBAPIError,
                match="Injected GIS insert failure",
            ):

                import_candidate_dataset(
                    db,
                    **dataset,
                )

            assert not db.in_transaction()

            assert db.execute(
                text("SELECT 1")
            ).scalar_one() == 1

        assert read_records() == before

    finally:

        with SessionLocal.begin() as db:

            db.execute(text(f"""
                DROP TRIGGER IF EXISTS
                {trigger_name} ON townships
            """))

            db.execute(text(f"""
                DROP FUNCTION IF EXISTS
                {function_name}()
            """))

    result = import_data(dataset)

    assert result.inserted == 1
    assert result.skipped == 44


def test_production_environment_rejected(
    dataset,
    monkeypatch,
):

    before = read_records()

    monkeypatch.setenv(
        "APP_ENV",
        "production",
    )

    with pytest.raises(
        GISImportError,
        match="testing environment",
    ):

        import_data(dataset)

    assert read_records() == before


def test_unsafe_database_configuration_rejected(
    dataset,
    monkeypatch,
):

    before = read_records()

    monkeypatch.setenv(
        "DATABASE_NAME",
        "rescuelink",
    )

    with pytest.raises(
        GISImportError,
        match="Unsafe database configuration",
    ):

        import_data(dataset)

    assert read_records() == before


def test_production_manifest_rejected(dataset):

    before = read_records()

    modified = copy.deepcopy(dataset)

    modified["manifest"][
        "production_import_allowed"
    ] = True

    with pytest.raises(
        GISImportError,
        match="Production import is not supported",
    ):

        import_data(modified)

    assert read_records() == before


def test_modified_index_rejected(dataset):

    before = read_records()

    modified = dict(dataset)

    modified["index_raw"] += b" "

    with pytest.raises(GISImportError):

        import_data(modified)

    assert read_records() == before


def test_existing_transaction_rejected(dataset):

    before = read_records()

    with SessionLocal() as db:

        db.execute(text("SELECT 1"))

        with pytest.raises(
            GISImportError,
            match="fresh database session",
        ):

            import_candidate_dataset(
                db,
                **dataset,
            )

        db.rollback()

    assert read_records() == before
