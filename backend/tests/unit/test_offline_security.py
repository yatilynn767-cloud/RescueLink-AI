from unittest.mock import MagicMock

import pytest

from backend.app.api.v1.offline_security import (
    etag_matches,
    snapshot_response,
)

from backend.app.services.offline_snapshot_reader import (
    OfflineSnapshot,
    OfflineSnapshotError,
)

from app.core.errors import APIError


@pytest.fixture
def reader():

    mock = MagicMock()

    mock.read.return_value = OfflineSnapshot(
        field="directory_jws",
        token="abc.def.ghi",
        etag='"test-hash"',
        version=42,
    )

    return mock


@pytest.mark.parametrize(
    "header,expected",
    [
        (None, False),
        ("", False),
        ('"different"', False),
        ('"test-hash"', True),
        ('W/"test-hash"', True),
        ("*", True),
        ('"other", "test-hash"', True),
    ],
)
def test_etag_matching(
    header,
    expected,
):

    assert (
        etag_matches(
            header,
            '"test-hash"',
        )
        is expected
    )


def test_snapshot_response(reader):

    response = snapshot_response(
        reader,
        snapshot_type="directory",
        if_none_match=None,
    )

    assert response.status_code == 200

    assert response.headers["etag"] == '"test-hash"'

    assert b"directory_jws" in response.body


def test_matching_etag_returns_304(reader):

    response = snapshot_response(
        reader,
        snapshot_type="directory",
        if_none_match='"test-hash"',
    )

    assert response.status_code == 304

    assert response.body == b""


def test_nonmatching_etag_returns_200(reader):

    response = snapshot_response(
        reader,
        snapshot_type="directory",
        if_none_match='"different"',
    )

    assert response.status_code == 200


def test_snapshot_checked_before_304(reader):

    reader.read.side_effect = OfflineSnapshotError("Expired snapshot")

    with pytest.raises(APIError):

        snapshot_response(
            reader,
            snapshot_type="directory",
            if_none_match='"test-hash"',
        )

    reader.read.assert_called_once_with("directory")


@pytest.mark.parametrize(
    "snapshot_type,field",
    [
        ("trust", "trust_bundle_jws"),
        ("revocation", "revocation_snapshot_jws"),
        ("directory", "directory_jws"),
    ],
)
def test_response_fields(
    reader,
    snapshot_type,
    field,
):

    reader.read.return_value = OfflineSnapshot(
        field=field,
        token="abc.def.ghi",
        etag='"test-hash"',
        version=42,
    )

    response = snapshot_response(
        reader,
        snapshot_type=snapshot_type,
        if_none_match=None,
    )

    assert response.status_code == 200

    assert field.encode() in response.body
