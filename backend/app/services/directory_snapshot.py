from copy import deepcopy

from datetime import (
    datetime,
    timedelta,
    timezone,
)

from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.schemas.team_directory import (
    DIRECTORY_SCHEMA_VERSION,
    DIRECTORY_ISSUER,
    MAX_DIRECTORY_VERSION,
    validate_directory_claims,
)

from backend.app.services.directory_team_data import (
    DirectoryTeamDataService,
)

from backend.app.services.directory_credentials import (
    DirectoryCredentialService,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

MAX_DIRECTORY_LIFETIME = timedelta(hours=48)


class DirectorySnapshotError(ValueError):
    pass


def validate_directory_version(
    version: int,
) -> None:

    if type(version) is not int or not 1 <= version <= MAX_DIRECTORY_VERSION:

        raise DirectorySnapshotError("Invalid directory snapshot version")


def validate_directory_lifetime(
    lifetime: timedelta,
) -> None:

    if not isinstance(
        lifetime,
        timedelta,
    ):

        raise DirectorySnapshotError("Invalid directory lifetime")

    if not (timedelta(milliseconds=1) <= lifetime <= MAX_DIRECTORY_LIFETIME):

        raise DirectorySnapshotError("Directory lifetime is outside allowed limits")


class DirectorySnapshotBuilder:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
    ):

        self.db = db

        self.trusted_root = trusted_root

        self.team_service = DirectoryTeamDataService(db)

        self.credential_service = DirectoryCredentialService(
            db,
            trusted_root,
        )

    def build_claims(
        self,
        *,
        version: int,
        now: datetime | None = None,
        lifetime: timedelta = MAX_DIRECTORY_LIFETIME,
    ) -> dict:

        validate_directory_version(version)

        validate_directory_lifetime(lifetime)

        if now is None:

            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.utcoffset() is None:

            raise DirectorySnapshotError("Invalid directory generation time")

        now = now.astimezone(timezone.utc)

        # Normalize to millisecond precision.

        now = now.replace(microsecond=(now.microsecond // 1000) * 1000)

        issued_at_ms = to_unix_ms(now)

        expires_at_ms = to_unix_ms(now + lifetime)

        self.db.flush()

        # Verify trust even when no eligible
        # rescue teams exist.

        trust_claims = self.credential_service.load_verified_trust_bundle(
            now=now,
        )

        # Do not build a directory whose
        # expiry exceeds the current trust bundle.

        expires_at_ms = min(
            expires_at_ms,
            trust_claims["expires_at_ms"],
        )

        if expires_at_ms <= issued_at_ms:

            raise DirectorySnapshotError("Directory has no valid lifetime")

        team_data = self.team_service.load_team_data(
            now=now,
        )

        teams = []

        seen_team_ids = set()

        seen_device_ids = set()

        for source_team in team_data.teams:

            # Preserve original service data.

            team = deepcopy(source_team)

            team_id = team["team_id"]

            if team_id in seen_team_ids:

                raise DirectorySnapshotError("Duplicate directory team")

            seen_team_ids.add(team_id)

            eligible_devices = self.credential_service.load_eligible_credentials(
                team=deepcopy(team),
                now=now,
            )

            devices = deepcopy(eligible_devices)

            for device in devices:

                device_id = device["device_id"]

                if device_id in seen_device_ids:

                    raise DirectorySnapshotError("Duplicate directory device")

                seen_device_ids.add(device_id)

            devices.sort(key=lambda device: device["device_id"])

            team["devices"] = devices

            teams.append(team)

        teams.sort(key=lambda team: team["team_id"])

        claims = {
            "schema_version": DIRECTORY_SCHEMA_VERSION,
            "issuer": DIRECTORY_ISSUER,
            "version": version,
            "issued_at_ms": issued_at_ms,
            "expires_at_ms": expires_at_ms,
            "boundary_dataset_version": (team_data.boundary_dataset_version),
            "teams": teams,
        }

        validate_directory_claims(
            claims,
            now_ms=issued_at_ms,
        )

        return claims
