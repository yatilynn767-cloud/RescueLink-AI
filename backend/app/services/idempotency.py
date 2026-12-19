
import hashlib
import json

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.models.administration import IdempotencyRecord


DEFAULT_RETENTION_HOURS = 24


@dataclass(frozen=True)
class IdempotencyResult:

    response_status: int
    response_body: dict


def calculate_request_hash(
    payload: dict,
) -> str:

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def acquire_idempotency_lock(
    db: Session,
    *,
    actor_type: str,
    actor_id: UUID,
    operation: str,
    idempotency_key: UUID,
) -> None:

    identity = json.dumps(
        [
            actor_type,
            str(actor_id),
            operation,
            str(idempotency_key),
        ],
        separators=(",", ":"),
    )

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).digest()

    lock_id = int.from_bytes(
        digest[:8],
        byteorder="big",
        signed=True,
    )

    db.execute(
        text(
            "SELECT pg_advisory_xact_lock(:lock_id)"
        ),
        {"lock_id": lock_id},
    )


def check_idempotency(
    db: Session,
    *,
    actor_type: str,
    actor_id: UUID,
    operation: str,
    idempotency_key: UUID,
    request_hash: str,
) -> IdempotencyResult | None:

    acquire_idempotency_lock(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        operation=operation,
        idempotency_key=idempotency_key,
    )

    record = db.scalar(
        select(IdempotencyRecord)
        .where(
            IdempotencyRecord.actor_type
            == actor_type,
            IdempotencyRecord.actor_id
            == actor_id,
            IdempotencyRecord.operation
            == operation,
            IdempotencyRecord.idempotency_key
            == idempotency_key,
        )
        .with_for_update()
        .execution_options(
            populate_existing=True
        )
    )

    if record is None:
        return None

    now = datetime.now(timezone.utc)

    if record.expires_at <= now:

        raise APIError(
            "IDEMPOTENCY_CONFLICT",
            "Idempotency key has expired",
            409,
        )

    if record.request_hash != request_hash:

        raise APIError(
            "IDEMPOTENCY_CONFLICT",
            "Idempotency key was used with different request data",
            409,
        )

    return IdempotencyResult(
        response_status=record.response_status,
        response_body=record.response_body,
    )


def save_idempotency_result(
    db: Session,
    *,
    actor_type: str,
    actor_id: UUID,
    operation: str,
    idempotency_key: UUID,
    request_hash: str,
    response_status: int,
    response_body: dict,
    retention_hours: int = DEFAULT_RETENTION_HOURS,
) -> None:

    if retention_hours <= 0:
        raise ValueError(
            "Retention must be positive"
        )

    now = datetime.now(timezone.utc)

    record = IdempotencyRecord(
        actor_type=actor_type,
        actor_id=actor_id,
        operation=operation,
        idempotency_key=idempotency_key,
        request_hash=request_hash,
        response_status=response_status,
        response_body=response_body,
        created_at=now,
        expires_at=now + timedelta(
            hours=retention_hours
        ),
    )

    db.add(record)
    db.flush()
