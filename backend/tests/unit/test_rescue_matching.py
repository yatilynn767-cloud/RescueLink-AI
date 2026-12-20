from datetime import datetime, timedelta, timezone

import pytest

from app.services.rescue_matching import (
    MatchingCandidate,
    MatchingError,
    normalize_availability,
    resource_matches,
    rank_candidates,
)


NOW = datetime(
    2027, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)


@pytest.mark.parametrize(
    "availability,age,expected",
    [
        ("available", 1, "available"),
        ("available", 24, "available"),
        ("available", 25, "unknown"),
        ("unavailable", 1, "unavailable"),
        ("unavailable", 25, "unknown"),
        ("unknown", 1, "unknown"),
    ],
)
def test_availability(availability, age, expected):

    assert normalize_availability(
        availability,
        NOW - timedelta(hours=age),
        NOW,
    ) == expected


def test_missing_availability_time():

    assert normalize_availability(
        "available",
        None,
        NOW,
    ) == "unknown"


def test_future_availability_time():

    with pytest.raises(MatchingError):
        normalize_availability(
            "available",
            NOW + timedelta(seconds=1),
            NOW,
        )


def test_naive_availability_time():

    with pytest.raises(MatchingError):
        normalize_availability(
            "available",
            NOW.replace(tzinfo=None),
            NOW,
        )


def test_invalid_availability():

    with pytest.raises(MatchingError):
        normalize_availability(
            "busy",
            NOW,
            NOW,
        )


@pytest.mark.parametrize(
    "resources,required,expected",
    [
        ([], "help", True),
        ([], "unknown", True),
        ([], "medical", False),
        (["medical"], "medical", True),
        (["Medical"], "medical", True),
        (["boat"], "flood", True),
        (["medical"], "flood", False),
        (["fire"], "medical", False),
        (["boat", "medical"], "boat", True),
        (["BOAT"], "FLOOD", True),
    ],
)
def test_resource_matching(resources, required, expected):

    assert resource_matches(
        resources,
        required,
    ) is expected


@pytest.mark.parametrize(
    "resources",
    [
        None,
        "boat",
        [123],
        [""],
        ["boat", "boat"],
    ],
)
def test_invalid_resources(resources):

    with pytest.raises(ValueError):
        resource_matches(resources, "help")


@pytest.mark.parametrize(
    "required",
    [
        None,
        "",
        " ",
        " medical ",
    ],
)
def test_invalid_assistance(required):

    with pytest.raises(ValueError):
        resource_matches(["medical"], required)


def candidate(team_id, availability):

    return MatchingCandidate(
        team_id=team_id,
        organization_name="Test Team",
        availability=availability,
        device_ids=("test-device",),
    )


def test_available_ranked_first():

    result = rank_candidates([
        candidate("a", "unknown"),
        candidate("b", "available"),
    ])

    assert [item.team_id for item in result] == ["b", "a"]


def test_deterministic_team_order():

    result = rank_candidates([
        candidate("c", "available"),
        candidate("a", "available"),
        candidate("b", "available"),
    ])

    assert [item.team_id for item in result] == [
        "a", "b", "c"
    ]


def test_empty_candidates():

    assert rank_candidates([]) == ()


def test_ranking_does_not_mutate_input():

    original = [
        candidate("b", "unknown"),
        candidate("a", "available"),
    ]

    rank_candidates(original)

    assert original[0].team_id == "b"

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

from app.services import rescue_matching as matching

from app.services.spatial_resolution import ResolutionStatus


VERSION = "test-boundaries-v1"
TOWNSHIP = "TEST-001"


@pytest.fixture
def service(monkeypatch):

    monkeypatch.setattr(
        matching,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="testing",
            database_name="rescuelink_test",
        ),
    )

    db = MagicMock()
    db.scalar.return_value = "rescuelink_test"
    db.new = []
    db.dirty = []
    db.deleted = []

    instance = matching.RescueMatchingService(
        db,
        MagicMock(),
    )

    instance.teams = MagicMock()
    instance.devices = MagicMock()
    instance.credentials = MagicMock()

    team = SimpleNamespace(
        team_id=UUID(int=1),
        organization_name="Test Rescue Team",
        availability="available",
        availability_reported_at=datetime.now(timezone.utc),
        resources=["medical", "boat"],
    )

    device = SimpleNamespace(
        device_id="a" * 64,
    )

    instance.teams.get_eligible_teams.return_value = [team]

    instance.teams.get_approved_coverage.return_value = [
        (TOWNSHIP, VERSION),
    ]

    instance.devices.get_active_devices.return_value = [device]

    instance.devices.get_latest_credential.return_value = object()

    instance.credentials.verify_device_credential.return_value = True

    resolver = MagicMock(
        return_value=SimpleNamespace(
            status=ResolutionStatus.RESOLVED,
            township_id=TOWNSHIP,
            dataset_version=VERSION,
        )
    )

    monkeypatch.setattr(
        matching,
        "resolve_township",
        resolver,
    )

    return instance, team, resolver


def run_match(instance, **overrides):

    arguments = {
        "latitude": 16.8,
        "longitude": 96.1,
        "dataset_version": VERSION,
        "required_assistance": "medical",
    }

    arguments.update(overrides)

    return instance.match(**arguments)


def test_successful_matching(service):

    instance, _, _ = service

    result = run_match(instance)

    assert result.status == matching.MatchingStatus.MATCHED
    assert result.township_id == TOWNSHIP
    assert len(result.candidates) == 1
    assert result.candidates[0].device_ids == ("a" * 64,)


def test_missing_location(service):

    instance, _, resolver = service

    result = run_match(
        instance,
        latitude=None,
        longitude=None,
    )

    assert result.pending_reason == "location_unavailable"

    resolver.assert_not_called()


def test_partial_location(service):

    instance, _, _ = service

    with pytest.raises(MatchingError):
        run_match(instance, latitude=None)


@pytest.mark.parametrize(
    "status,reason",
    [
        (
            ResolutionStatus.UNRESOLVED,
            "township_unresolved",
        ),
        (
            ResolutionStatus.AMBIGUOUS,
            "township_ambiguous",
        ),
    ],
)
def test_pending_spatial_resolution(
    service,
    status,
    reason,
):

    instance, _, resolver = service

    resolver.return_value.status = status

    result = run_match(instance)

    assert result.pending_reason == reason
    assert result.candidates == ()

    instance.teams.get_eligible_teams.assert_not_called()


def test_wrong_coverage(service):

    instance, _, _ = service

    instance.teams.get_approved_coverage.return_value = [
        ("OTHER-001", VERSION),
    ]

    assert run_match(instance).candidates == ()

    instance.devices.get_active_devices.assert_not_called()


def test_wrong_dataset_coverage(service):

    instance, _, _ = service

    instance.teams.get_approved_coverage.return_value = [
        (TOWNSHIP, "wrong-version"),
    ]

    assert run_match(instance).candidates == ()


def test_full_coverage_preserved(service):

    instance, _, _ = service

    instance.teams.get_approved_coverage.return_value = [
        (TOWNSHIP, VERSION),
        ("OTHER-001", "other-version"),
    ]

    result = run_match(instance)

    assert len(result.candidates) == 1

    claims = (
        instance.credentials.verify_device_credential
        .call_args.kwargs["team"]
    )

    assert claims["coverage_township_ids"] == [
        "OTHER-001",
        TOWNSHIP,
    ]


def test_unavailable_team(service):

    instance, team, _ = service

    team.availability = "unavailable"

    assert run_match(instance).candidates == ()


def test_missing_resource(service):

    instance, team, _ = service

    team.resources = ["fire"]

    assert run_match(instance).candidates == ()


def test_no_active_devices(service):

    instance, _, _ = service

    instance.devices.get_active_devices.return_value = []

    assert run_match(instance).candidates == ()


def test_invalid_credential(service):

    instance, _, _ = service

    instance.credentials.verify_device_credential.return_value = False

    result = run_match(instance)

    assert result.candidates == ()
    assert result.pending_reason == "no_eligible_team"

    instance.devices.get_latest_credential.assert_called_once()


def test_no_eligible_teams(service):

    instance, _, _ = service

    instance.teams.get_eligible_teams.return_value = []

    result = run_match(instance)

    assert result.pending_reason == "no_eligible_team"

    instance.credentials.load_verified_trust_bundle.assert_called_once()


def test_trust_failure_fails_closed(service):

    instance, _, _ = service

    instance.credentials.load_verified_trust_bundle.side_effect = (
        ValueError("Invalid trust")
    )

    with pytest.raises(ValueError, match="Invalid trust"):
        run_match(instance)

    instance.teams.get_eligible_teams.assert_not_called()


def test_spatial_failure_fails_closed(service):

    instance, _, resolver = service

    resolver.side_effect = ValueError("Invalid dataset")

    with pytest.raises(ValueError, match="Invalid dataset"):
        run_match(instance)


def test_no_transaction_mutations(service):

    instance, _, _ = service

    run_match(instance)

    instance.db.commit.assert_not_called()
    instance.db.rollback.assert_not_called()
    instance.db.flush.assert_not_called()
    instance.db.add.assert_not_called()
    instance.db.delete.assert_not_called()


def test_pending_mutations_rejected(service):

    instance, _, _ = service

    instance.db.new = [object()]

    with pytest.raises(MatchingError):
        run_match(instance)


def test_production_rejected(service, monkeypatch):

    instance, _, _ = service

    monkeypatch.setattr(
        matching,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="production",
            database_name="rescuelink",
        ),
    )

    with pytest.raises(MatchingError):
        run_match(instance)


def test_non_test_database_rejected(service, monkeypatch):

    instance, _, _ = service

    monkeypatch.setattr(
        matching,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="testing",
            database_name="rescuelink",
        ),
    )

    with pytest.raises(MatchingError):
        run_match(instance)



def test_actual_database_identity_rejected(service):

    instance, _, resolver = service

    instance.db.scalar.return_value = "rescuelink"

    with pytest.raises(
        MatchingError,
        match="Unsafe connected database",
    ):
        run_match(instance)

    resolver.assert_not_called()
    instance.teams.get_eligible_teams.assert_not_called()


def test_database_identity_failure_fails_closed(service):

    instance, _, resolver = service

    instance.db.scalar.side_effect = RuntimeError(
        "Database unavailable"
    )

    with pytest.raises(
        RuntimeError,
        match="Database unavailable",
    ):
        run_match(instance)

    resolver.assert_not_called()


def test_actual_database_identity_checked(service):

    instance, _, _ = service

    run_match(instance)

    instance.db.scalar.assert_called_once()

    statement = instance.db.scalar.call_args.args[0]

    assert str(statement) == "SELECT current_database()"
