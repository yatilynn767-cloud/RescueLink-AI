from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.services import (
    publication_audit as module,
)

from backend.app.services.publication_audit import (
    PublicationAuditService,
    PublicationAuditError,
    SYSTEM_ACTOR_ID,
    SYSTEM_ACTOR_TYPE,
    RECOVERY_ACTION,
)


@pytest.fixture
def context(monkeypatch):

    db = MagicMock()

    audit = MagicMock()

    monkeypatch.setattr(
        module,
        "record_audit",
        audit,
    )

    service = PublicationAuditService(db)

    job = SimpleNamespace(
        job_id=uuid4(),
        snapshot_type="revocation",
        status="completed",
        snapshot_version=43,
        completed_at=datetime.now(timezone.utc),
        attempt_count=2,
    )

    return SimpleNamespace(
        db=db,
        audit=audit,
        service=service,
        job=job,
    )


def test_record_recovery_completed(context):

    context.service.record_recovery_completed(context.job)

    context.audit.assert_called_once()


def test_system_actor(context):

    context.service.record_recovery_completed(context.job)

    arguments = context.audit.call_args.kwargs

    assert arguments["actor_type"] == (SYSTEM_ACTOR_TYPE)

    assert arguments["actor_id"] == (SYSTEM_ACTOR_ID)


def test_recovery_action(context):

    context.service.record_recovery_completed(context.job)

    arguments = context.audit.call_args.kwargs

    assert arguments["action"] == (RECOVERY_ACTION)


def test_target_id(context):

    context.service.record_recovery_completed(context.job)

    arguments = context.audit.call_args.kwargs

    assert arguments["target_type"] == ("publication_job")

    assert arguments["target_id"] == str(context.job.job_id)


def test_audit_metadata(context):

    context.service.record_recovery_completed(context.job)

    metadata = context.audit.call_args.kwargs["metadata"]

    assert metadata["snapshot_type"] == "revocation"

    assert metadata["snapshot_version"] == 43

    assert metadata["attempt_count"] == 2

    assert isinstance(
        metadata["completed_at_ms"],
        int,
    )


def test_directory_publication(context):

    context.job.snapshot_type = "directory"

    context.service.record_recovery_completed(context.job)

    metadata = context.audit.call_args.kwargs["metadata"]

    assert metadata["snapshot_type"] == "directory"


def test_invalid_job_id(context):

    context.job.job_id = "invalid"

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


def test_pending_job_rejected(context):

    context.job.status = "pending"

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


def test_invalid_snapshot_type(context):

    context.job.snapshot_type = "unknown"

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


@pytest.mark.parametrize(
    "version",
    [
        None,
        0,
        -1,
        True,
        "43",
        2**63,
    ],
)
def test_invalid_snapshot_version(
    context,
    version,
):

    context.job.snapshot_version = version

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


def test_missing_completion_time(context):

    context.job.completed_at = None

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


@pytest.mark.parametrize(
    "attempt_count",
    [
        -1,
        True,
        None,
        "2",
    ],
)
def test_invalid_attempt_count(
    context,
    attempt_count,
):

    context.job.attempt_count = attempt_count

    with pytest.raises(PublicationAuditError):

        context.service.record_recovery_completed(context.job)

    context.audit.assert_not_called()


def test_no_direct_commit(context):

    context.service.record_recovery_completed(context.job)

    context.db.commit.assert_not_called()


def test_no_direct_rollback(context):

    context.service.record_recovery_completed(context.job)

    context.db.rollback.assert_not_called()


def test_audit_failure_propagates(context):

    context.audit.side_effect = RuntimeError("Audit database failure")

    with pytest.raises(RuntimeError):

        context.service.record_recovery_completed(context.job)


def test_no_sensitive_metadata(context):

    context.service.record_recovery_completed(context.job)

    metadata = context.audit.call_args.kwargs["metadata"]

    assert set(metadata) == {
        "snapshot_type",
        "snapshot_version",
        "completed_at_ms",
        "attempt_count",
    }
