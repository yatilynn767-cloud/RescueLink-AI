from dataclasses import dataclass
from datetime import (
    datetime,
    timedelta,
    timezone,
)

from sqlalchemy.orm import Session

from backend.app.repositories.team_directory import (
    TeamDirectoryRepository,
)

from backend.app.schemas.team_directory import (
    validate_text,
    validate_directory_team,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

AVAILABILITY_MAX_AGE = timedelta(hours=24)

VALID_AVAILABILITY = {
    "available",
    "unavailable",
    "unknown",
}


class DirectoryTeamDataError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DirectoryTeamData:

    boundary_dataset_version: str

    teams: list[dict]


def normalize_availability(
    *,
    availability: str,
    reported_at: datetime | None,
    now: datetime,
) -> tuple[str, int | None]:

    if not isinstance(now, datetime) or now.utcoffset() is None:

        raise DirectoryTeamDataError("Invalid current time")

    if not isinstance(availability, str) or availability not in VALID_AVAILABILITY:

        raise DirectoryTeamDataError("Invalid stored availability")

    if reported_at is None:

        return "unknown", None

    if not isinstance(reported_at, datetime) or reported_at.utcoffset() is None:

        raise DirectoryTeamDataError("Invalid availability timestamp")

    if reported_at > now:

        raise DirectoryTeamDataError("Availability timestamp is in the future")

    reported_at_ms = to_unix_ms(reported_at)

    if now - reported_at >= AVAILABILITY_MAX_AGE:

        return "unknown", reported_at_ms

    return availability, reported_at_ms


class DirectoryTeamDataService:

    def __init__(
        self,
        db: Session,
    ):

        self.db = db

        self.repository = TeamDirectoryRepository(db)

    def load_team_data(
        self,
        *,
        now: datetime | None = None,
    ) -> DirectoryTeamData:

        if now is None:

            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.utcoffset() is None:

            raise DirectoryTeamDataError("Invalid directory generation time")

        now = now.astimezone(timezone.utc)

        issued_at_ms = to_unix_ms(now)

        self.db.flush()

        dataset_versions = self.repository.get_boundary_dataset_versions()

        if len(dataset_versions) != 1:

            raise DirectoryTeamDataError(
                "Expected exactly one boundary dataset version"
            )

        dataset_version = validate_text(
            dataset_versions[0],
            field="boundary_dataset_version",
        )

        eligible_teams = self.repository.get_eligible_teams(
            now=now,
        )

        records = []

        seen_team_ids = set()

        for team in eligible_teams:

            team_id = str(team.team_id)

            if team_id in seen_team_ids:

                raise DirectoryTeamDataError("Duplicate authoritative team")

            seen_team_ids.add(team_id)

            if team.access_status != "active":

                continue

            coverage_rows = self.repository.get_approved_coverage(
                team_id=team.team_id,
            )

            if not coverage_rows:

                continue

            coverage_ids = set()

            for township_id, coverage_version in coverage_rows:

                if coverage_version != dataset_version:

                    raise DirectoryTeamDataError(
                        "Inconsistent boundary dataset version"
                    )

                validate_text(
                    township_id,
                    field="township_id",
                )

                coverage_ids.add(township_id)

            availability, reported_at_ms = normalize_availability(
                availability=team.availability,
                reported_at=team.availability_reported_at,
                now=now,
            )

            if not isinstance(
                team.resources,
                list,
            ):

                raise DirectoryTeamDataError("Invalid team resources")

            resources = set()

            for resource in team.resources:

                validate_text(
                    resource,
                    field="resource",
                )

                resources.add(resource)

            record = {
                "team_id": team_id,
                "organization_name": team.organization_name,
                "coverage_township_ids": sorted(coverage_ids),
                "resources": sorted(resources),
                "availability": availability,
                "availability_reported_at_ms": reported_at_ms,
                "devices": [],
            }

            validate_directory_team(
                record,
                issued_at_ms=issued_at_ms,
            )

            records.append(record)

        records.sort(key=lambda record: record["team_id"])

        return DirectoryTeamData(
            boundary_dataset_version=dataset_version,
            teams=records,
        )
