from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.administration import RescueTeam

from backend.app.models.offline_security import (
    Revocation,
)

from backend.app.schemas.revocation_request import (
    validate_revocation_request,
)

SNAPSHOT_SCHEMA_VERSION = 1

SNAPSHOT_ISSUER = "rescuelink-authority"

MAX_SNAPSHOT_LIFETIME = timedelta(days=7)

MAX_SNAPSHOT_VERSION = 2**63 - 1


class RevocationSnapshotError(ValueError):
    pass


TARGET_FIELDS = {
    "credential": (
        "credential_id",
        "revoked_credentials",
    ),
    "device": (
        "device_id",
        "revoked_devices",
    ),
    "issuer_key": (
        "issuer_kid",
        "revoked_issuer_kids",
    ),
    "team": (
        "team_id",
        "revoked_teams",
    ),
}


def to_unix_ms(value: datetime) -> int:

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise RevocationSnapshotError("Timezone-aware datetime required")

    epoch = datetime(
        1970,
        1,
        1,
        tzinfo=timezone.utc,
    )

    return (value - epoch) // timedelta(milliseconds=1)


def validate_version(version: int) -> None:

    if type(version) is not int or version < 1 or version > MAX_SNAPSHOT_VERSION:
        raise RevocationSnapshotError("Invalid snapshot version")


class RevocationSnapshotBuilder:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

    def build_claims(
        self,
        *,
        version: int,
        now: datetime | None = None,
        lifetime: timedelta = MAX_SNAPSHOT_LIFETIME,
    ) -> dict:

        validate_version(version)

        if now is None:

            now = datetime.now(timezone.utc)

        issued_at_ms = to_unix_ms(now)

        if issued_at_ms < 0:

            raise RevocationSnapshotError("Invalid issue timestamp")

        if (
            not isinstance(lifetime, timedelta)
            or lifetime <= timedelta(0)
            or lifetime > MAX_SNAPSHOT_LIFETIME
        ):

            raise RevocationSnapshotError("Invalid snapshot lifetime")

        expires_at_ms = to_unix_ms(now + lifetime)

        if expires_at_ms <= issued_at_ms:

            raise RevocationSnapshotError("Invalid expiration timestamp")

        # Ensure pending changes in this
        # transaction are visible to queries.

        self.db.flush()

        records = self.db.scalars(
            select(Revocation)
            .where(Revocation.effective_at <= now)
            .order_by(
                Revocation.effective_at,
                Revocation.revocation_id,
            )
        ).all()

        revoked = {
            "revoked_credentials": set(),
            "revoked_devices": set(),
            "revoked_issuer_kids": set(),
            "revoked_teams": set(),
        }

        for record in records:

            if record.target_type not in TARGET_FIELDS:

                raise RevocationSnapshotError("Unknown revocation target")

            attribute, field = TARGET_FIELDS[record.target_type]

            target = getattr(
                record,
                attribute,
                None,
            )

            if target is None:

                raise RevocationSnapshotError("Missing revocation target")

            target_id = str(target)

            validate_revocation_request(
                {
                    "target_type": record.target_type,
                    "target_id": target_id,
                    "reason": "Snapshot validation",
                }
            )

            revoked[field].add(target_id)

        suspended_team_ids = self.db.scalars(
            select(RescueTeam.team_id).where(RescueTeam.access_status == "suspended")
        ).all()

        suspended_teams = set()

        for team_id in suspended_team_ids:

            target_id = str(team_id)

            validate_revocation_request(
                {
                    "target_type": "team",
                    "target_id": target_id,
                    "reason": "Snapshot validation",
                }
            )

            suspended_teams.add(target_id)

        # Permanent revocation takes precedence.

        suspended_teams.difference_update(revoked["revoked_teams"])

        return {
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "issuer": SNAPSHOT_ISSUER,
            "version": version,
            "issued_at_ms": issued_at_ms,
            "expires_at_ms": expires_at_ms,
            "revoked_credentials": sorted(revoked["revoked_credentials"]),
            "revoked_devices": sorted(revoked["revoked_devices"]),
            "revoked_issuer_kids": sorted(revoked["revoked_issuer_kids"]),
            "revoked_teams": sorted(revoked["revoked_teams"]),
            "suspended_teams": sorted(suspended_teams),
        }
