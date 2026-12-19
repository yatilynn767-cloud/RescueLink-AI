from datetime import (
    datetime,
    timedelta,
    timezone,
)

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.services.directory_team_data import (
    DirectoryTeamDataService,
    DirectoryTeamDataError,
    normalize_availability,
)

from backend.app.schemas.team_directory import (
    DirectoryValidationError,
)

from backend.app.repositories.team_directory import (
    TeamDirectoryRepository,
)

NOW = datetime(
    2027,
    1,
    1,
    tzinfo=timezone.utc,
)


@pytest.fixture
def context():

    db = MagicMock()

    service = DirectoryTeamDataService(db)

    repository = MagicMock()

    service.repository = repository

    team = SimpleNamespace(
        team_id=uuid4(),
        organization_name="ရန်ကုန် ကယ်ဆယ်ရေးအဖွဲ့",
        access_status="active",
        availability="available",
        availability_reported_at=NOW,
        resources=[
            "ambulance",
            "rescue_vehicle",
        ],
        contact_phone="private",
        contact_email="private",
        password_hash="private",
    )

    repository.get_boundary_dataset_versions.return_value = ["test-v1"]

    repository.get_eligible_teams.return_value = [team]

    repository.get_approved_coverage.return_value = [
        ("TOWNSHIP-B", "test-v1"),
        ("TOWNSHIP-A", "test-v1"),
    ]

    return SimpleNamespace(
        db=db,
        service=service,
        repository=repository,
        team=team,
    )


def load(context):

    return context.service.load_team_data(now=NOW)


def test_valid_team_data(context):

    result = load(context)

    assert len(result.teams) == 1

    assert result.boundary_dataset_version == "test-v1"


def test_organization_name(context):

    result = load(context)

    assert result.teams[0]["organization_name"] == (context.team.organization_name)


def test_team_id(context):

    result = load(context)

    assert result.teams[0]["team_id"] == str(context.team.team_id)


def test_sorted_coverage(context):

    result = load(context)

    assert result.teams[0]["coverage_township_ids"] == [
        "TOWNSHIP-A",
        "TOWNSHIP-B",
    ]


def test_duplicate_coverage_removed(context):

    context.repository.get_approved_coverage.return_value = [
        ("TOWNSHIP-A", "test-v1"),
        ("TOWNSHIP-A", "test-v1"),
    ]

    result = load(context)

    assert result.teams[0]["coverage_township_ids"] == ["TOWNSHIP-A"]


def test_resources_sorted_and_deduplicated(context):

    context.team.resources = [
        "vehicle",
        "ambulance",
        "vehicle",
    ]

    result = load(context)

    assert result.teams[0]["resources"] == [
        "ambulance",
        "vehicle",
    ]


def test_devices_initially_empty(context):

    result = load(context)

    assert result.teams[0]["devices"] == []


def test_private_information_excluded(context):

    result = load(context)

    assert set(result.teams[0]) == {
        "team_id",
        "organization_name",
        "coverage_township_ids",
        "resources",
        "availability",
        "availability_reported_at_ms",
        "devices",
    }


def test_empty_team_list(context):

    context.repository.get_eligible_teams.return_value = []

    result = load(context)

    assert result.teams == []


def test_no_approved_coverage(context):

    context.repository.get_approved_coverage.return_value = []

    result = load(context)

    assert result.teams == []


@pytest.mark.parametrize(
    "status",
    [
        "suspended",
        "revoked",
        "unknown",
    ],
)
def test_ineligible_team_excluded(
    context,
    status,
):

    context.team.access_status = status

    result = load(context)

    assert result.teams == []


@pytest.mark.parametrize(
    "versions",
    [
        [],
        ["v1", "v2"],
    ],
)
def test_invalid_dataset_versions(
    context,
    versions,
):

    context.repository.get_boundary_dataset_versions.return_value = versions

    with pytest.raises(DirectoryTeamDataError):

        load(context)


def test_mixed_coverage_dataset(context):

    context.repository.get_approved_coverage.return_value = [
        ("TOWNSHIP-A", "different-v2")
    ]

    with pytest.raises(DirectoryTeamDataError):

        load(context)


def test_duplicate_team_rejected(context):

    context.repository.get_eligible_teams.return_value = [
        context.team,
        context.team,
    ]

    with pytest.raises(DirectoryTeamDataError):

        load(context)


def test_invalid_resources(context):

    context.team.resources = "ambulance"

    with pytest.raises(DirectoryTeamDataError):

        load(context)


def test_invalid_resource_value(context):

    context.team.resources = [None]

    with pytest.raises(DirectoryValidationError):

        load(context)


def test_invalid_organization_name(context):

    context.team.organization_name = ""

    with pytest.raises(DirectoryValidationError):

        load(context)


@pytest.mark.parametrize(
    "availability",
    [
        "available",
        "unavailable",
        "unknown",
    ],
)
def test_fresh_availability(
    availability,
):

    status, reported_at_ms = normalize_availability(
        availability=availability,
        reported_at=NOW - timedelta(hours=2),
        now=NOW,
    )

    assert status == availability

    assert isinstance(
        reported_at_ms,
        int,
    )


@pytest.mark.parametrize(
    "hours",
    [
        24,
        25,
        48,
    ],
)
def test_stale_availability(hours):

    status, reported_at_ms = normalize_availability(
        availability="available",
        reported_at=NOW - timedelta(hours=hours),
        now=NOW,
    )

    assert status == "unknown"

    assert reported_at_ms is not None


def test_missing_availability_timestamp():

    result = normalize_availability(
        availability="available",
        reported_at=None,
        now=NOW,
    )

    assert result == (
        "unknown",
        None,
    )


def test_future_availability_timestamp():

    with pytest.raises(DirectoryTeamDataError):

        normalize_availability(
            availability="available",
            reported_at=NOW + timedelta(seconds=1),
            now=NOW,
        )


def test_naive_availability_timestamp():

    with pytest.raises(DirectoryTeamDataError):

        normalize_availability(
            availability="available",
            reported_at=NOW.replace(tzinfo=None),
            now=NOW,
        )


def test_invalid_availability():

    with pytest.raises(DirectoryTeamDataError):

        normalize_availability(
            availability="invalid",
            reported_at=NOW,
            now=NOW,
        )


def test_no_database_commit(context):

    load(context)

    context.db.commit.assert_not_called()


def test_no_database_rollback(context):

    load(context)

    context.db.rollback.assert_not_called()


def test_original_availability_not_modified(context):

    context.team.availability_reported_at = NOW - timedelta(hours=48)

    result = load(context)

    assert result.teams[0]["availability"] == "unknown"

    assert context.team.availability == "available"


def test_eligible_team_query_filters():

    db = MagicMock()

    db.scalars.return_value.all.return_value = []

    repository = TeamDirectoryRepository(db)

    repository.get_eligible_teams(now=NOW)

    statement = db.scalars.call_args.args[0]

    sql = str(statement.compile(compile_kwargs={"literal_binds": True})).lower()

    assert "access_status = 'active'" in sql

    assert "status = 'approved'" in sql

    assert "not (exists" in sql

    assert "revocations" in sql


def test_approved_coverage_query_filters():

    db = MagicMock()

    db.execute.return_value.all.return_value = []

    repository = TeamDirectoryRepository(db)

    repository.get_approved_coverage(team_id=uuid4())

    statement = db.execute.call_args.args[0]

    sql = str(statement).lower()

    assert "team_coverage.is_active is true" in sql

    assert "townships.dataset_version" in sql


def test_dataset_version_query_is_distinct():

    db = MagicMock()

    db.scalars.return_value.all.return_value = ["test-v1"]

    repository = TeamDirectoryRepository(db)

    result = repository.get_boundary_dataset_versions()

    statement = db.scalars.call_args.args[0]

    assert "distinct" in str(statement).lower()

    assert result == ["test-v1"]
