from unittest.mock import MagicMock

import pytest

from backend.app.services.snapshot_version import (
    SnapshotVersionService,
    SnapshotVersionError,
    SNAPSHOT_LOCK_IDS,
    MAX_SNAPSHOT_VERSION,
)


@pytest.fixture
def context():

    db = MagicMock()

    service = SnapshotVersionService(db)

    return db, service


@pytest.mark.parametrize(
    "snapshot_type",
    [
        "trust",
        "revocation",
        "directory",
    ],
)
def test_first_version(
    context,
    snapshot_type,
):

    db, service = context

    db.scalar.return_value = None

    assert service.allocate_next_version(snapshot_type) == 1

    db.commit.assert_not_called()


@pytest.mark.parametrize(
    "latest",
    [1, 41, 100, 1000],
)
def test_next_version(
    context,
    latest,
):

    db, service = context

    db.scalar.return_value = latest

    assert service.allocate_next_version("revocation") == latest + 1


@pytest.mark.parametrize(
    "snapshot_type",
    [
        "unknown",
        "",
        None,
        123,
    ],
)
def test_invalid_snapshot_type(
    context,
    snapshot_type,
):

    db, service = context

    with pytest.raises(SnapshotVersionError):

        service.allocate_next_version(snapshot_type)

    db.execute.assert_not_called()

    db.scalar.assert_not_called()


@pytest.mark.parametrize(
    "latest",
    [
        0,
        -1,
        True,
        "42",
        MAX_SNAPSHOT_VERSION,
    ],
)
def test_invalid_latest_version(
    context,
    latest,
):

    db, service = context

    db.scalar.return_value = latest

    with pytest.raises(SnapshotVersionError):

        service.allocate_next_version("revocation")


def test_advisory_lock(context):

    db, service = context

    service.acquire_lock("revocation")

    statement, parameters = db.execute.call_args.args

    assert "pg_advisory_xact_lock" in str(statement)

    assert parameters == {
        "lock_id": SNAPSHOT_LOCK_IDS["revocation"],
    }


def test_lock_before_version_read(context):

    db, service = context

    db.scalar.return_value = 42

    service.allocate_next_version("revocation")

    assert db.mock_calls[0][0] == "execute"

    assert db.mock_calls[1][0] == "scalar"


def test_unique_lock_ids():

    lock_ids = list(SNAPSHOT_LOCK_IDS.values())

    assert len(lock_ids) == len(set(lock_ids))


def test_no_internal_commit(context):

    db, service = context

    db.scalar.return_value = 1

    service.allocate_next_version("revocation")

    db.commit.assert_not_called()

    db.rollback.assert_not_called()
