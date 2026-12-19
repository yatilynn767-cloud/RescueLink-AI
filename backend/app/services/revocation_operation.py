from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session

from app.api.dependencies import AdminPrincipal
from app.core.errors import APIError
from app.services.audit import record_audit
from app.services.idempotency import (
    calculate_request_hash,
    check_idempotency,
    save_idempotency_result,
)

from backend.app.crypto.root_trust import TrustedRoot
from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)
from backend.app.repositories.publication_jobs import (
    PublicationJobRepository,
)
from backend.app.services.idempotency_recovery import (
    IdempotencyRecoveryService,
    create_pending_record,
    pending_publication_body,
)
from backend.app.services.revocation_transaction import (
    RevocationTransactionCoordinator,
    RevocationTransactionResult,
)

VALID_OPERATIONS = {
    "admin_revocation",
    "admin_team_access",
}


@dataclass(frozen=True, slots=True)
class RevocationOperationResponse:
    status_code: int
    body: dict


class RevocationOperationService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db

        self.jobs = PublicationJobRepository(db)

        self.recovery = IdempotencyRecoveryService(db)

        self.coordinator = RevocationTransactionCoordinator(
            db,
            trusted_root,
            key_provider,
        )

    def execute(
        self,
        *,
        admin: AdminPrincipal,
        idempotency_key: UUID,
        operation: str,
        target_type: str,
        target_id: str,
        reason: str,
        payload: dict,
        authorize: Callable[[], None],
        mutate: Callable[[], dict],
    ) -> RevocationOperationResponse:

        try:
            if operation not in VALID_OPERATIONS:
                raise APIError(
                    "INVALID_REQUEST",
                    "Unsupported operation",
                    400,
                )

            if not isinstance(idempotency_key, UUID):
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid idempotency key",
                    400,
                )

            if (
                not isinstance(reason, str)
                or not reason.strip()
                or len(reason.strip()) > 2000
                or "\x00" in reason
            ):
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid reason",
                    400,
                )

            if not isinstance(payload, dict):
                raise APIError(
                    "INVALID_REQUEST",
                    "Invalid payload",
                    400,
                )

            reason = reason.strip()

            self.coordinator.publication_service.acquire_publication_locks()

            authorize()

            request_hash = calculate_request_hash(
                {
                    "operation": operation,
                    "target_type": target_type,
                    "target_id": target_id,
                    "reason": reason,
                    "payload": payload,
                }
            )

            identity = {
                "actor_type": "admin",
                "actor_id": admin.admin_id,
                "operation": operation,
                "idempotency_key": idempotency_key,
                "request_hash": request_hash,
            }

            previous = check_idempotency(
                self.db,
                **identity,
            )

            if previous is not None:

                recovered = self.recovery.recover(previous)

                self.db.commit()

                return RevocationOperationResponse(
                    status_code=recovered.status_code,
                    body=recovered.body,
                )

            pending_job_id = None
            response = None

            def record_pending(
                mutation_result: dict,
            ) -> None:

                nonlocal pending_job_id

                job = self.jobs.enqueue(
                    snapshot_type="revocation",
                )

                pending_job_id = job.job_id

            def record_outcome(
                result: RevocationTransactionResult,
            ) -> None:

                nonlocal response

                if result.published:
                    status_code = 200

                    body = {
                        **result.mutation_result,
                        "snapshot_version": result.snapshot_version,
                    }

                    stored_body = body

                else:
                    if pending_job_id is None:
                        raise RuntimeError("Missing publication recovery job")

                    status_code = 503

                    body = pending_publication_body()

                    stored_body = create_pending_record(
                        job_id=pending_job_id,
                        mutation_result=result.mutation_result,
                    )

                record_audit(
                    self.db,
                    actor_type="admin",
                    actor_id=admin.admin_id,
                    action=operation,
                    target_type=target_type,
                    target_id=target_id,
                    reason=reason,
                    metadata={
                        "publication_status": result.publication_status,
                        "snapshot_version": result.snapshot_version,
                        "publication_job_id": (
                            str(pending_job_id) if pending_job_id is not None else None
                        ),
                        "idempotency_key": str(idempotency_key),
                    },
                )

                save_idempotency_result(
                    self.db,
                    **identity,
                    response_status=status_code,
                    response_body=stored_body,
                )

                response = RevocationOperationResponse(
                    status_code=status_code,
                    body=body,
                )

            self.coordinator.execute(
                mutate=mutate,
                record_pending=record_pending,
                record_outcome=record_outcome,
            )

            if response is None:
                raise RuntimeError("Operation response unavailable")

            return response

        except Exception:
            self.db.rollback()
            raise
