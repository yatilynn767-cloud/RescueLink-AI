from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from backend.app.services.revocation_transaction import (
    RevocationTransactionCoordinator,
    RevocationTransactionError,
)


@pytest.fixture
def context():

    db = MagicMock()

    coordinator = RevocationTransactionCoordinator(
        db,
        MagicMock(),
        MagicMock(),
    )

    coordinator.publication_service = MagicMock()

    coordinator.publication_service.stage_snapshot.return_value = SimpleNamespace(
        version=42,
    )

    mutate = MagicMock(
        return_value={
            "target_type": "device",
            "target_id": "a" * 64,
        }
    )

    record_pending = MagicMock()

    record_outcome = MagicMock()

    return SimpleNamespace(
        db=db,
        coordinator=coordinator,
        mutate=mutate,
        record_pending=record_pending,
        record_outcome=record_outcome,
    )


def execute(context):

    return context.coordinator.execute(
        mutate=context.mutate,
        record_pending=context.record_pending,
        record_outcome=context.record_outcome,
    )


def test_successful_publication(context):

    result = execute(context)

    assert result.published is True

    assert result.publication_status == "published"

    assert result.snapshot_version == 42

    context.db.commit.assert_called_once()

    context.db.rollback.assert_not_called()

    context.record_pending.assert_not_called()


def test_publication_failure(context):

    context.coordinator.publication_service.stage_snapshot.side_effect = RuntimeError(
        "Signing unavailable"
    )

    result = execute(context)

    assert result.published is False

    assert result.publication_status == "pending"

    assert result.snapshot_version is None

    context.record_pending.assert_called_once_with(result.mutation_result)

    context.db.commit.assert_called_once()


def test_mutation_failure(context):

    context.mutate.side_effect = ValueError("Unauthorized mutation")

    with pytest.raises(ValueError):

        execute(context)

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()

    context.coordinator.publication_service.stage_snapshot.assert_not_called()


def test_invalid_mutation_result(context):

    context.mutate.return_value = None

    with pytest.raises(RevocationTransactionError):

        execute(context)

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()


def test_audit_failure(context):

    context.record_outcome.side_effect = RuntimeError("Audit persistence failed")

    with pytest.raises(RuntimeError):

        execute(context)

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()


def test_recovery_record_failure(context):

    context.coordinator.publication_service.stage_snapshot.side_effect = RuntimeError(
        "Signing failed"
    )

    context.record_pending.side_effect = RuntimeError("Recovery persistence failed")

    with pytest.raises(RuntimeError):

        execute(context)

    context.db.rollback.assert_called_once()

    context.db.commit.assert_not_called()


def test_commit_failure(context):

    context.db.commit.side_effect = RuntimeError("Commit failed")

    with pytest.raises(RuntimeError):

        execute(context)

    context.db.rollback.assert_called_once()


def test_nested_transaction(context):

    execute(context)

    context.db.begin_nested.assert_called_once()

    nested = context.db.begin_nested.return_value

    nested.__enter__.assert_called_once()

    nested.__exit__.assert_called_once()


def test_record_outcome(context):

    result = execute(context)

    context.record_outcome.assert_called_once_with(result)


def test_lock_before_mutation(context):

    events = []

    context.coordinator.publication_service.acquire_publication_locks.side_effect = (
        lambda: events.append("lock")
    )

    def mutate():

        events.append("mutate")

        return {
            "target_type": "device",
        }

    context.mutate.side_effect = mutate

    context.coordinator.publication_service.stage_snapshot.side_effect = lambda: (
        events.append("publish") or SimpleNamespace(version=42)
    )

    context.record_outcome.side_effect = lambda result: events.append("audit")

    context.db.commit.side_effect = lambda: events.append("commit")

    execute(context)

    assert events == [
        "lock",
        "mutate",
        "publish",
        "audit",
        "commit",
    ]
