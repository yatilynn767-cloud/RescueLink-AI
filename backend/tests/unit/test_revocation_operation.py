from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.core.errors import APIError

from backend.app.services import (
    revocation_operation as module,
)

from backend.app.services.revocation_operation import (
    RevocationOperationService,
)

from backend.app.services.revocation_transaction import (
    RevocationTransactionResult,
)


@pytest.fixture
def context(monkeypatch):

    db = MagicMock()

    service = RevocationOperationService(
        db,
        MagicMock(),
        MagicMock(),
    )

    service.coordinator = MagicMock()

    service.jobs = MagicMock()

    service.jobs.enqueue.return_value = SimpleNamespace(
        job_id=uuid4(),
    )

    admin = SimpleNamespace(
        admin_id=uuid4(),
        role="super_admin",
    )

    check = MagicMock(
        return_value=None,
    )

    save = MagicMock()

    audit = MagicMock()

    monkeypatch.setattr(
        module,
        "check_idempotency",
        check,
    )

    monkeypatch.setattr(
        module,
        "save_idempotency_result",
        save,
    )

    monkeypatch.setattr(
        module,
        "record_audit",
        audit,
    )

    mutation_result = {
        "revocation_id": str(uuid4()),
        "effective_at_ms": 1798761600000,
    }

    mutate = MagicMock(
        return_value=mutation_result,
    )

    authorize = MagicMock()

    def coordinate(
        *,
        mutate,
        record_pending,
        record_outcome,
    ):

        result = RevocationTransactionResult(
            mutation_result=mutate(),
            publication_status="published",
            snapshot_version=42,
        )

        record_outcome(result)

        db.commit()

        return result

    service.coordinator.execute.side_effect = coordinate

    return SimpleNamespace(
        db=db,
        service=service,
        admin=admin,
        check=check,
        save=save,
        audit=audit,
        mutate=mutate,
        authorize=authorize,
        mutation_result=mutation_result,
        key=uuid4(),
    )


def execute(
    context,
    **overrides,
):

    arguments = {
        "admin": context.admin,
        "idempotency_key": context.key,
        "operation": "admin_revocation",
        "target_type": "device",
        "target_id": "a" * 64,
        "reason": "Device reported stolen",
        "payload": {
            "target_type": "device",
            "target_id": "a" * 64,
            "reason": "Device reported stolen",
        },
        "authorize": context.authorize,
        "mutate": context.mutate,
    }

    arguments.update(overrides)

    return context.service.execute(**arguments)


def test_successful_operation(context):

    response = execute(context)

    assert response.status_code == 200

    assert response.body["snapshot_version"] == 42

    context.mutate.assert_called_once()

    context.audit.assert_called_once()

    context.save.assert_called_once()

    context.service.jobs.enqueue.assert_not_called()


def test_audit_actor(context):

    execute(context)

    arguments = context.audit.call_args.kwargs

    assert arguments["actor_type"] == "admin"

    assert arguments["actor_id"] == context.admin.admin_id

    assert arguments["action"] == "admin_revocation"


def test_audit_metadata(context):

    execute(context)

    metadata = context.audit.call_args.kwargs["metadata"]

    assert metadata["publication_status"] == "published"

    assert metadata["snapshot_version"] == 42

    assert metadata["publication_job_id"] is None


def test_saved_response(context):

    response = execute(context)

    arguments = context.save.call_args.kwargs

    assert arguments["response_status"] == 200

    assert arguments["response_body"] == response.body


def test_idempotent_replay(context):

    context.check.return_value = SimpleNamespace(
        response_status=200,
        response_body={
            "snapshot_version": 42,
        },
    )

    response = execute(context)

    assert response.status_code == 200

    assert response.body == {
        "snapshot_version": 42,
    }

    context.authorize.assert_called_once()

    context.mutate.assert_not_called()

    context.audit.assert_not_called()

    context.save.assert_not_called()

    context.service.coordinator.execute.assert_not_called()

    context.service.jobs.enqueue.assert_not_called()


def test_idempotency_conflict(context):

    context.check.side_effect = APIError(
        "IDEMPOTENCY_CONFLICT",
        "Different request body",
        409,
    )

    with pytest.raises(APIError) as error:

        execute(context)

    assert error.value.status_code == 409

    context.mutate.assert_not_called()

    context.db.rollback.assert_called_once()


def test_authorization_failure(context):

    context.authorize.side_effect = APIError(
        "FORBIDDEN",
        "Access denied",
        403,
    )

    with pytest.raises(APIError) as error:

        execute(context)

    assert error.value.status_code == 403

    context.check.assert_not_called()

    context.mutate.assert_not_called()


def test_publication_pending(context):

    def coordinate(
        *,
        mutate,
        record_pending,
        record_outcome,
    ):

        mutation_result = mutate()

        record_pending(mutation_result)

        result = RevocationTransactionResult(
            mutation_result=mutation_result,
            publication_status="pending",
            snapshot_version=None,
        )

        record_outcome(result)

        context.db.commit()

        return result

    context.service.coordinator.execute.side_effect = coordinate

    response = execute(context)

    assert response.status_code == 503

    assert response.body["error"]["code"] == "PUBLICATION_PENDING"

    context.service.jobs.enqueue.assert_called_once_with(
        snapshot_type="revocation",
    )

    stored_body = context.save.call_args.kwargs["response_body"]

    assert "_publication_recovery" in stored_body

    assert "_publication_recovery" not in response.body

    recovery = stored_body["_publication_recovery"]

    assert recovery["job_id"] == str(context.service.jobs.enqueue.return_value.job_id)

    assert recovery["mutation_result"] == context.mutation_result

    assert context.save.call_args.kwargs["response_status"] == 503

    context.audit.assert_called_once()

    metadata = context.audit.call_args.kwargs["metadata"]

    assert metadata["publication_status"] == "pending"

    assert metadata["snapshot_version"] is None

    assert metadata["publication_job_id"] == recovery["job_id"]


def test_request_hash_includes_target(context):

    execute(context)

    first = context.check.call_args.kwargs["request_hash"]

    execute(
        context,
        target_id="b" * 64,
    )

    second = context.check.call_args.kwargs["request_hash"]

    assert first != second


@pytest.mark.parametrize(
    "operation",
    ["unknown", "", "delete_all"],
)
def test_invalid_operation(
    context,
    operation,
):

    with pytest.raises(APIError):

        execute(
            context,
            operation=operation,
        )

    context.mutate.assert_not_called()


@pytest.mark.parametrize(
    "key",
    [None, "", "invalid"],
)
def test_invalid_idempotency_key(
    context,
    key,
):

    with pytest.raises(APIError):

        execute(
            context,
            idempotency_key=key,
        )

    context.mutate.assert_not_called()


@pytest.mark.parametrize(
    "reason",
    [
        "",
        "   ",
        None,
        "a" * 2001,
        "invalid\x00reason",
    ],
)
def test_invalid_reason(
    context,
    reason,
):

    with pytest.raises(APIError):

        execute(
            context,
            reason=reason,
        )

    context.mutate.assert_not_called()


def test_recovered_idempotent_response(context):

    context.check.return_value = SimpleNamespace(
        response_status=503,
        response_body={
            "error": {
                "code": "PUBLICATION_PENDING",
            },
        },
    )

    context.service.recovery = MagicMock()

    context.service.recovery.recover.return_value = SimpleNamespace(
        status_code=200,
        body={
            **context.mutation_result,
            "snapshot_version": 43,
        },
    )

    response = execute(context)

    assert response.status_code == 200

    assert response.body["snapshot_version"] == 43

    assert response.body["revocation_id"] == context.mutation_result["revocation_id"]

    context.authorize.assert_called_once()

    context.service.recovery.recover.assert_called_once_with(
        context.check.return_value,
    )

    context.mutate.assert_not_called()

    context.service.coordinator.execute.assert_not_called()

    context.save.assert_not_called()

    context.audit.assert_not_called()

    context.service.jobs.enqueue.assert_not_called()

    context.db.commit.assert_called_once()


def test_pending_idempotent_response(context):

    context.check.return_value = SimpleNamespace(
        response_status=503,
        response_body={
            "error": {
                "code": "PUBLICATION_PENDING",
            },
        },
    )

    context.service.recovery = MagicMock()

    context.service.recovery.recover.return_value = SimpleNamespace(
        status_code=503,
        body={
            "error": {
                "code": "PUBLICATION_PENDING",
            },
        },
    )

    response = execute(context)

    assert response.status_code == 503

    assert response.body["error"]["code"] == "PUBLICATION_PENDING"

    context.authorize.assert_called_once()

    context.mutate.assert_not_called()

    context.save.assert_not_called()

    context.service.jobs.enqueue.assert_not_called()

    context.service.coordinator.execute.assert_not_called()


def test_recovery_authorization_failure(context):

    context.authorize.side_effect = APIError(
        "FORBIDDEN",
        "Access denied",
        403,
    )

    context.service.recovery = MagicMock()

    with pytest.raises(APIError) as error:

        execute(context)

    assert error.value.status_code == 403

    context.check.assert_not_called()

    context.service.recovery.recover.assert_not_called()

    context.mutate.assert_not_called()
