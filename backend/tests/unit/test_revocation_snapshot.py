from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.services.revocation_snapshot import (
    RevocationSnapshotBuilder,
    RevocationSnapshotError,
    MAX_SNAPSHOT_VERSION,
)


@pytest.fixture
def context():

    db = MagicMock()

    builder = RevocationSnapshotBuilder(db)

    now = datetime(
        2027,
        1,
        1,
        tzinfo=timezone.utc,
    )

    db.scalars.return_value.all.return_value = []

    return db, builder, now


def make_record(
    target_type,
    target_id,
):

    fields = {
        "credential": "credential_id",
        "device": "device_id",
        "issuer_key": "issuer_kid",
        "team": "team_id",
    }

    return SimpleNamespace(
        target_type=target_type,
        **{
            fields[target_type]: target_id,
        },
    )


def test_empty_snapshot(context):

    db, builder, now = context

    result = builder.build_claims(
        version=1,
        now=now,
    )

    assert result == {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": 1798761600000,
        "expires_at_ms": 1799366400000,
        "revoked_credentials": [],
        "revoked_devices": [],
        "revoked_issuer_kids": [],
        "revoked_teams": [],
        "suspended_teams": [],
    }

    db.commit.assert_not_called()


def test_all_revocation_types(context):

    db, builder, now = context

    credential_id = uuid4()

    team_id = uuid4()

    suspended_team_id = uuid4()

    records = [
        make_record(
            "credential",
            credential_id,
        ),
        make_record(
            "device",
            "a" * 64,
        ),
        make_record(
            "issuer_key",
            "test-key-01",
        ),
        make_record(
            "team",
            team_id,
        ),
    ]

    revocation_result = MagicMock()

    revocation_result.all.return_value = records

    suspension_result = MagicMock()

    suspension_result.all.return_value = [
        suspended_team_id,
    ]

    db.scalars.side_effect = [
        revocation_result,
        suspension_result,
    ]

    result = builder.build_claims(
        version=42,
        now=now,
    )

    assert result["version"] == 42

    assert result["revoked_credentials"] == [str(credential_id)]

    assert result["revoked_devices"] == ["a" * 64]

    assert result["revoked_issuer_kids"] == ["test-key-01"]

    assert result["revoked_teams"] == [str(team_id)]

    assert result["suspended_teams"] == [str(suspended_team_id)]


def test_sorted_unique_ids(context):

    db, builder, now = context

    revocation_result = MagicMock()

    revocation_result.all.return_value = [
        make_record("device", "b" * 64),
        make_record("device", "a" * 64),
        make_record("device", "b" * 64),
    ]

    suspension_result = MagicMock()

    suspension_result.all.return_value = []

    db.scalars.side_effect = [
        revocation_result,
        suspension_result,
    ]

    result = builder.build_claims(
        version=2,
        now=now,
    )

    assert result["revoked_devices"] == [
        "a" * 64,
        "b" * 64,
    ]


def test_permanent_revocation_precedence(context):

    db, builder, now = context

    team_id = uuid4()

    revocation_result = MagicMock()

    revocation_result.all.return_value = [
        make_record("team", team_id),
    ]

    suspension_result = MagicMock()

    suspension_result.all.return_value = [
        team_id,
    ]

    db.scalars.side_effect = [
        revocation_result,
        suspension_result,
    ]

    result = builder.build_claims(
        version=2,
        now=now,
    )

    assert result["revoked_teams"] == [str(team_id)]

    assert result["suspended_teams"] == []


@pytest.mark.parametrize(
    "version",
    [
        0,
        -1,
        True,
        "1",
        1.5,
        None,
        MAX_SNAPSHOT_VERSION + 1,
    ],
)
def test_invalid_version(
    context,
    version,
):

    db, builder, now = context

    with pytest.raises(RevocationSnapshotError):

        builder.build_claims(
            version=version,
            now=now,
        )

    db.scalars.assert_not_called()


@pytest.mark.parametrize(
    "lifetime",
    [
        timedelta(0),
        timedelta(days=-1),
        timedelta(days=8),
        timedelta(microseconds=1),
        None,
        "7 days",
    ],
)
def test_invalid_lifetime(
    context,
    lifetime,
):

    db, builder, now = context

    with pytest.raises(RevocationSnapshotError):

        builder.build_claims(
            version=1,
            now=now,
            lifetime=lifetime,
        )


def test_shorter_lifetime(context):

    db, builder, now = context

    result = builder.build_claims(
        version=1,
        now=now,
        lifetime=timedelta(days=1),
    )

    assert result["expires_at_ms"] - result["issued_at_ms"] == 86400000


def test_naive_timestamp(context):

    db, builder, now = context

    with pytest.raises(RevocationSnapshotError):

        builder.build_claims(
            version=1,
            now=now.replace(tzinfo=None),
        )


def test_unknown_revocation_type(context):

    db, builder, now = context

    db.scalars.return_value.all.return_value = [SimpleNamespace(target_type="unknown")]

    with pytest.raises(RevocationSnapshotError):

        builder.build_claims(
            version=1,
            now=now,
        )


def test_missing_target(context):

    db, builder, now = context

    db.scalars.return_value.all.return_value = [
        SimpleNamespace(
            target_type="credential",
            credential_id=None,
        )
    ]

    with pytest.raises(RevocationSnapshotError):

        builder.build_claims(
            version=1,
            now=now,
        )


def test_flush_before_read(context):

    db, builder, now = context

    builder.build_claims(
        version=1,
        now=now,
    )

    assert db.mock_calls[0][0] == "flush"

    db.commit.assert_not_called()
