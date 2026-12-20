from unittest.mock import MagicMock

import pytest

from app.services.spatial_resolution import (
    ResolutionStatus,
    SpatialResolutionError,
    resolve_township,
    validate_coordinates,
    validate_dataset_version,
)


VERSION = "test-boundaries-v1"


@pytest.mark.parametrize(
    "latitude,longitude",
    [
        (16.84, 96.15),
        (0, 0),
        (-90, -180),
        (90, 180),
    ],
)
def test_valid_coordinates(latitude, longitude):

    validate_coordinates(
        latitude,
        longitude,
    )


@pytest.mark.parametrize(
    "latitude,longitude",
    [
        (91, 96),
        (-91, 96),
        (16, 181),
        (16, -181),
        (float("nan"), 96),
        (16, float("inf")),
        (float("-inf"), 96),
        (True, 96),
        (16, False),
        ("16.84", 96),
        (None, 96),
        (16, None),
    ],
)
def test_invalid_coordinates(latitude, longitude):

    with pytest.raises(SpatialResolutionError):
        validate_coordinates(
            latitude,
            longitude,
        )


@pytest.mark.parametrize(
    "version",
    [
        "",
        " ",
        " version",
        "version ",
        None,
        123,
        "a" * 201,
    ],
)
def test_invalid_dataset_version(version):

    with pytest.raises(SpatialResolutionError):
        validate_dataset_version(version)


def make_db(rows):

    db = MagicMock()

    db.execute.return_value.mappings.return_value.all.return_value = rows

    return db


def row(
    township_id,
    *,
    matches=True,
    valid=True,
):

    return {
        "township_id": township_id,
        "name": f"Township {township_id}",
        "valid": valid,
        "matches": matches,
    }


def resolve(db):

    return resolve_township(
        db,
        latitude=16.84,
        longitude=96.15,
        dataset_version=VERSION,
    )


def test_single_match():

    db = make_db([
        row("T001"),
        row("T002", matches=False),
    ])

    result = resolve(db)

    assert result.status == ResolutionStatus.RESOLVED
    assert result.township_id == "T001"
    assert result.township_name == "Township T001"
    assert result.dataset_version == VERSION
    assert result.candidate_ids == ("T001",)


def test_no_match():

    db = make_db([
        row("T001", matches=False),
    ])

    result = resolve(db)

    assert result.status == ResolutionStatus.UNRESOLVED
    assert result.township_id is None
    assert result.township_name is None
    assert result.candidate_ids == ()


def test_multiple_matches():

    db = make_db([
        row("T001"),
        row("T002"),
    ])

    result = resolve(db)

    assert result.status == ResolutionStatus.AMBIGUOUS
    assert result.township_id is None
    assert result.township_name is None
    assert result.candidate_ids == (
        "T001",
        "T002",
    )


def test_missing_dataset():

    db = make_db([])

    with pytest.raises(
        SpatialResolutionError,
        match="unavailable",
    ):
        resolve(db)


def test_invalid_geometry_fails_closed():

    db = make_db([
        row("T001"),
        row(
            "T002",
            matches=False,
            valid=False,
        ),
    ])

    with pytest.raises(
        SpatialResolutionError,
        match="Invalid dataset boundaries",
    ):
        resolve(db)


def test_invalid_input_does_not_query_database():

    db = MagicMock()

    with pytest.raises(SpatialResolutionError):
        resolve_township(
            db,
            latitude=999,
            longitude=96,
            dataset_version=VERSION,
        )

    db.execute.assert_not_called()


def test_invalid_version_does_not_query_database():

    db = MagicMock()

    with pytest.raises(SpatialResolutionError):
        resolve_township(
            db,
            latitude=16,
            longitude=96,
            dataset_version="",
        )

    db.execute.assert_not_called()


def test_query_parameter_order():

    db = make_db([
        row("T001"),
    ])

    resolve(db)

    args = db.execute.call_args.args

    assert args[1] == {
        "latitude": 16.84,
        "longitude": 96.15,
        "version": VERSION,
    }

    assert "ST_Covers" in str(args[0])
    assert "ST_IsValid" in str(args[0])


def test_service_does_not_commit():

    db = make_db([
        row("T001"),
    ])

    resolve(db)

    db.commit.assert_not_called()
    db.rollback.assert_not_called()
