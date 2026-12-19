from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from backend.app.services.periodic_snapshot_refresh import (
    PeriodicSnapshotRefreshService,
    get_refresh_reason,
)


@pytest.fixture
def now():

    return datetime(
        2026,
        12,
        19,
        12,
        0,
        0,
        tzinfo=timezone.utc,
    )


def make_snapshot(
    now,
    *,
    age_hours=1,
    remaining_hours=48,
    version=42,
):

    return SimpleNamespace(
        version=version,
        issued_at=now - timedelta(hours=age_hours),
        expires_at=now + timedelta(hours=remaining_hours),
    )


def test_missing_snapshot(now):

    assert (
        get_refresh_reason(
            None,
            now=now,
        )
        == "missing"
    )


def test_fresh_snapshot(now):

    snapshot = make_snapshot(now)

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        is None
    )


def test_daily_refresh(now):

    snapshot = make_snapshot(
        now,
        age_hours=24,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "daily_refresh"
    )


def test_old_snapshot(now):

    snapshot = make_snapshot(
        now,
        age_hours=48,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "daily_refresh"
    )


def test_expired_snapshot(now):

    snapshot = make_snapshot(
        now,
        age_hours=48,
        remaining_hours=-1,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "expired"
    )


def test_expiry_boundary(now):

    snapshot = make_snapshot(
        now,
        remaining_hours=0,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "expired"
    )


def test_near_expiry(now):

    snapshot = make_snapshot(
        now,
        remaining_hours=0.5,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "near_expiry"
    )


def test_safety_margin_boundary(now):

    snapshot = make_snapshot(
        now,
        remaining_hours=1,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        == "near_expiry"
    )


def test_outside_safety_margin(now):

    snapshot = make_snapshot(
        now,
        remaining_hours=2,
    )

    assert (
        get_refresh_reason(
            snapshot,
            now=now,
        )
        is None
    )


def test_future_issue_time(now):

    snapshot = make_snapshot(
        now,
        age_hours=-1,
    )

    with pytest.raises(ValueError):

        get_refresh_reason(
            snapshot,
            now=now,
        )


def test_naive_current_time(now):

    with pytest.raises(ValueError):

        get_refresh_reason(
            None,
            now=now.replace(tzinfo=None),
        )


def test_naive_snapshot_timestamp(now):

    snapshot = make_snapshot(now)

    snapshot.issued_at = snapshot.issued_at.replace(tzinfo=None)

    with pytest.raises(ValueError):

        get_refresh_reason(
            snapshot,
            now=now,
        )


def test_invalid_validity_period(now):

    snapshot = make_snapshot(now)

    snapshot.expires_at = snapshot.issued_at

    with pytest.raises(ValueError):

        get_refresh_reason(
            snapshot,
            now=now,
        )


@pytest.fixture
def context():

    db = MagicMock()

    service = PeriodicSnapshotRefreshService(
        db,
        MagicMock(),
        MagicMock(),
    )

    service.repository = MagicMock()

    service.publication_service = MagicMock()

    service.publication_service.stage_snapshot.return_value = SimpleNamespace(
        version=43,
    )

    return SimpleNamespace(
        db=db,
        service=service,
    )


def test_publish_missing_snapshot(context):

    context.service.repository.get_latest_snapshot.return_value = None

    result = context.service.refresh_if_due()

    assert result.refreshed is True

    assert result.reason == "missing"

    assert result.snapshot_version == 43

    context.db.commit.assert_called_once()


def test_skip_fresh_snapshot(context):

    context.service.repository.get_latest_snapshot.return_value = make_snapshot(
        datetime.now(timezone.utc)
    )

    result = context.service.refresh_if_due()

    assert result.refreshed is False

    assert result.reason == "not_due"

    assert result.snapshot_version == 42

    context.service.publication_service.stage_snapshot.assert_not_called()

    context.db.commit.assert_called_once()


def test_refresh_old_snapshot(context):

    context.service.repository.get_latest_snapshot.return_value = make_snapshot(
        datetime.now(timezone.utc),
        age_hours=25,
    )

    result = context.service.refresh_if_due()

    assert result.refreshed is True

    assert result.reason == "daily_refresh"

    assert result.snapshot_version == 43


def test_publication_lock_before_read(context):

    order = []

    def acquire_lock():

        order.append("lock")

    def read_snapshot(snapshot_type):

        order.append("read")

        return None

    context.service.publication_service.acquire_publication_locks.side_effect = (
        acquire_lock
    )

    context.service.repository.get_latest_snapshot.side_effect = read_snapshot

    context.service.refresh_if_due()

    assert order == [
        "lock",
        "read",
    ]


def test_publication_failure_rolls_back(context):

    context.service.repository.get_latest_snapshot.return_value = None

    context.service.publication_service.stage_snapshot.side_effect = RuntimeError(
        "Signing failed"
    )

    with pytest.raises(RuntimeError):

        context.service.refresh_if_due()

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()


def test_commit_failure_rolls_back(context):

    context.service.repository.get_latest_snapshot.return_value = None

    context.db.commit.side_effect = RuntimeError("Commit failed")

    with pytest.raises(RuntimeError):

        context.service.refresh_if_due()

    context.db.rollback.assert_called_once()


def test_lock_failure_rolls_back(context):

    context.service.publication_service.acquire_publication_locks.side_effect = (
        RuntimeError("Lock unavailable")
    )

    with pytest.raises(RuntimeError):

        context.service.refresh_if_due()

    context.service.repository.get_latest_snapshot.assert_not_called()

    context.db.rollback.assert_called_once()


def test_snapshot_type(context):

    context.service.repository.get_latest_snapshot.return_value = None

    context.service.refresh_if_due()

    context.service.repository.get_latest_snapshot.assert_called_once_with("revocation")
