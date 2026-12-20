"""Signature verification and idempotent storage for direct SOS intake."""

import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from geoalchemy2.elements import WKTElement
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.errors import APIError
from app.crypto.encoding import b64url_decode
from app.crypto.jws import JWSValidationError, verify_compact_jws
from app.models.sos import IncidentEvent, SosIncident
from app.schemas.sos import SosCreatedEvent, SosIntakeResponse


EVENT_TYPE = "rescuelink-event+jws"
MAX_FUTURE_SKEW_MS = 10 * 60 * 1000


def _strict_json_object(raw: bytes) -> dict:
    def reject_duplicates(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")

            result[key] = value

        return result

    def reject_constant(_value):
        raise ValueError("Invalid JSON constant")

    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )

    if not isinstance(value, dict):
        raise ValueError("Expected JSON object")

    return value


def _read_unverified_event_payload(event_jws: str) -> dict:
    try:
        event_jws.encode("ascii")
        segments = event_jws.split(".")

        if len(segments) != 3 or not all(segments):
            raise ValueError("Invalid compact JWS")

        return _strict_json_object(b64url_decode(segments[1]))
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError) as error:
        raise APIError(
            "INVALID_SOS_EVENT",
            "Invalid signed SOS event",
            400,
        ) from error


def verify_sos_created_event(event_jws: str) -> SosCreatedEvent:
    unverified_payload = _read_unverified_event_payload(event_jws)

    try:
        event = SosCreatedEvent.model_validate(unverified_payload)
        signing_key = b64url_decode(
            event.actor_public_keys.s,
            expected_length=32,
        )
        exchange_key = b64url_decode(
            event.actor_public_keys.x,
            expected_length=32,
        )
        device_id = hashlib.sha256(signing_key + exchange_key).hexdigest()

        if device_id != event.actor_device_id:
            raise ValueError("Device fingerprint mismatch")

        public_key = Ed25519PublicKey.from_public_bytes(signing_key)
        verified_payload = verify_compact_jws(
            event_jws,
            {event.actor_device_id: public_key},
            expected_type=EVENT_TYPE,
        )

        if verified_payload != unverified_payload:
            raise ValueError("Signed event payload mismatch")

        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

        if event.reported_at_ms > now_ms + MAX_FUTURE_SKEW_MS:
            raise ValueError("Event timestamp is too far in the future")

        if (
            event.data.location is not None
            and event.data.location.captured_at_ms > now_ms + MAX_FUTURE_SKEW_MS
        ):
            raise ValueError("Location timestamp is too far in the future")

        return event
    except (ValueError, TypeError, JWSValidationError) as error:
        raise APIError(
            "INVALID_SOS_EVENT",
            "Invalid signed SOS event",
            400,
        ) from error


def _response(
    *,
    result: str,
    event: SosCreatedEvent,
    received_at: datetime,
) -> SosIntakeResponse:
    received_at_ms = int(received_at.timestamp() * 1000)

    return SosIntakeResponse(
        result=result,
        event_id=event.event_id,
        sos_id=event.sos_id,
        received_at_ms=received_at_ms,
    )


def store_sos_created_event(
    db: Session,
    *,
    event: SosCreatedEvent,
    event_jws: str,
) -> SosIntakeResponse:
    event_hash = hashlib.sha256(event_jws.encode("ascii")).hexdigest()

    try:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtextextended(:lock_key, 0))"
            ),
            {"lock_key": f"rescuelink:sos:{event.event_id}"},
        )

        existing = db.scalar(
            select(IncidentEvent)
            .where(IncidentEvent.event_id == event.event_id)
            .with_for_update()
        )

        if existing is not None:
            if existing.event_hash != event_hash:
                raise APIError(
                    "EVENT_ID_CONFLICT",
                    "Event ID was already used with different content",
                    409,
                )

            db.commit()

            return _response(
                result="already_stored",
                event=event,
                received_at=existing.received_at,
            )

        data = event.data
        location = data.location
        point = None

        if location is not None:
            point = WKTElement(
                f"POINT({location.longitude} {location.latitude})",
                srid=4326,
            )

        received_at = datetime.now(timezone.utc)
        incident = SosIncident(
            sos_id=event.sos_id,
            origin_device_id=event.actor_device_id,
            input_type=data.input_type,
            language=data.language,
            reported_at_ms=event.reported_at_ms,
            location=point,
            location_accuracy_m=(
                location.accuracy_m if location is not None else None
            ),
            location_captured_at_ms=(
                location.captured_at_ms if location is not None else None
            ),
            reported_township_id=data.township_id,
            township_source=data.township_source,
            boundary_dataset_version=data.boundary_dataset_version,
            event_data=data.model_dump(mode="json"),
            received_at=received_at,
        )
        event_record = IncidentEvent(
            event_id=event.event_id,
            sos_id=event.sos_id,
            event_type=event.event_type,
            actor_device_id=event.actor_device_id,
            event_jws=event_jws,
            event_hash=event_hash,
            reported_at_ms=event.reported_at_ms,
            received_at=received_at,
        )

        db.add(incident)

        # Persist the parent row before inserting its dependent event.
        # Both records remain in the same database transaction.
        db.flush()

        db.add(event_record)
        db.commit()

        return _response(
            result="stored",
            event=event,
            received_at=received_at,
        )
    except Exception:
        db.rollback()
        raise
