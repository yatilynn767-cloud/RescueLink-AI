from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.crypto.root_trust import TrustedRoot
from app.repositories.team_directory import TeamDirectoryRepository
from app.repositories.directory_devices import DirectoryDeviceRepository
from app.services.directory_credentials import DirectoryCredentialService
from app.services.spatial_resolution import (
    resolve_township,
    validate_dataset_version,
    ResolutionStatus,
)
from app.schemas.team_directory import (
    validate_text,
    validate_string_list,
)


class MatchingError(ValueError):
    pass


class MatchingStatus(str, Enum):
    MATCHED = "matched"
    PENDING = "pending"


@dataclass(frozen=True, slots=True)
class MatchingCandidate:
    team_id: str
    organization_name: str
    availability: str
    device_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MatchingResult:
    status: MatchingStatus
    dataset_version: str
    township_id: str | None = None
    candidates: tuple[MatchingCandidate, ...] = ()
    pending_reason: str | None = None


def normalize_availability(
    availability: str,
    reported_at: datetime | None,
    now: datetime,
) -> str:

    if availability not in {
        "available",
        "unavailable",
        "unknown",
    }:
        raise MatchingError("Invalid availability")

    if reported_at is None:
        return "unknown"

    if reported_at.utcoffset() is None:
        raise MatchingError("Invalid availability timestamp")

    if reported_at > now:
        raise MatchingError("Future availability timestamp")

    if now - reported_at > timedelta(hours=24):
        return "unknown"

    return availability


def resource_matches(
    resources: list,
    required_assistance: str,
) -> bool:

    validate_string_list(
        resources,
        field="resources",
    )

    validate_text(
        required_assistance,
        field="required_assistance",
    )

    required = required_assistance.casefold()

    if required in {"help", "unknown"}:
        return True

    if required == "flood":
        required = "boat"

    available = {
        resource.casefold()
        for resource in resources
    }

    return required in available


def rank_candidates(
    candidates: list[MatchingCandidate],
) -> tuple[MatchingCandidate, ...]:

    return tuple(
        sorted(
            candidates,
            key=lambda candidate: (
                0 if candidate.availability == "available" else 1,
                candidate.team_id,
            ),
        )
    )


class RescueMatchingService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
    ):
        self.db = db

        self.teams = TeamDirectoryRepository(db)

        self.devices = DirectoryDeviceRepository(db)

        self.credentials = DirectoryCredentialService(
            db,
            trusted_root,
        )

    def match(
        self,
        *,
        latitude: float | None,
        longitude: float | None,
        dataset_version: str,
        required_assistance: str = "help",
    ) -> MatchingResult:

        settings = get_settings()

        # Initial integration is restricted to testing.
        if (
            settings.app_env != "testing"
            or settings.database_name != "rescuelink_test"
        ):
            raise MatchingError(
                "Matching is restricted to the test environment"
            )

        if self.db.new or self.db.dirty or self.db.deleted:
            raise MatchingError(
                "Matching requires a session without pending mutations"
            )

        validate_dataset_version(dataset_version)

        validate_text(
            required_assistance,
            field="required_assistance",
        )

        now = datetime.now(timezone.utc)

        def pending(
            reason: str,
            township_id: str | None = None,
        ) -> MatchingResult:

            return MatchingResult(
                status=MatchingStatus.PENDING,
                dataset_version=dataset_version,
                township_id=township_id,
                pending_reason=reason,
            )

        if latitude is None and longitude is None:
            return pending("location_unavailable")

        if latitude is None or longitude is None:
            raise MatchingError("Incomplete coordinates")

        with self.db.no_autoflush:

            actual_database = self.db.scalar(
                text("SELECT current_database()")
            )

            if actual_database != "rescuelink_test":
                raise MatchingError(
                    "Unsafe connected database"
                )

            resolution = resolve_township(
                self.db,
                latitude=latitude,
                longitude=longitude,
                dataset_version=dataset_version,
            )

            if resolution.status == ResolutionStatus.UNRESOLVED:
                return pending("township_unresolved")

            if resolution.status == ResolutionStatus.AMBIGUOUS:
                return pending("township_ambiguous")

            township_id = resolution.township_id

            if (
                resolution.status != ResolutionStatus.RESOLVED
                or not township_id
                or resolution.dataset_version != dataset_version
            ):
                raise MatchingError("Invalid spatial resolution")

            # Fail closed if trust verification fails.
            trust_claims = self.credentials.load_verified_trust_bundle(
                now=now,
            )

            candidates = []

            for team in self.teams.get_eligible_teams(now=now):

                coverage = self.teams.get_approved_coverage(
                    team_id=team.team_id,
                )

                if (township_id, dataset_version) not in coverage:
                    continue

                availability = normalize_availability(
                    team.availability,
                    team.availability_reported_at,
                    now,
                )

                if availability == "unavailable":
                    continue

                if not resource_matches(
                    team.resources,
                    required_assistance,
                ):
                    continue

                # Preserve all approved coverage for signed
                # credential verification, including other versions.
                coverage_ids = sorted(
                    {row[0] for row in coverage}
                )

                team_claims = {
                    "team_id": str(team.team_id),
                    "organization_name": team.organization_name,
                    "coverage_township_ids": coverage_ids,
                }

                eligible_device_ids = []

                for device in self.devices.get_active_devices(
                    team_id=team.team_id,
                ):

                    credential = self.devices.get_latest_credential(
                        device_id=device.device_id,
                    )

                    if not self.credentials.verify_device_credential(
                        device=device,
                        credential=credential,
                        team=team_claims,
                        trust_claims=trust_claims,
                        now=now,
                    ):
                        continue

                    eligible_device_ids.append(device.device_id)

                if not eligible_device_ids:
                    continue

                candidates.append(
                    MatchingCandidate(
                        team_id=str(team.team_id),
                        organization_name=team.organization_name,
                        availability=availability,
                        device_ids=tuple(
                            sorted(set(eligible_device_ids))
                        ),
                    )
                )

            if not candidates:
                return pending(
                    "no_eligible_team",
                    township_id,
                )

            return MatchingResult(
                status=MatchingStatus.MATCHED,
                dataset_version=dataset_version,
                township_id=township_id,
                candidates=rank_candidates(candidates),
            )
