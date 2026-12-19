from copy import deepcopy

from datetime import (
    datetime,
    timedelta,
    timezone,
)

from types import SimpleNamespace

from unittest.mock import MagicMock

from uuid import uuid4

import pytest

from backend.app.services.directory_snapshot import (
    DirectorySnapshotBuilder,
    DirectorySnapshotError,
    MAX_DIRECTORY_LIFETIME,
    validate_directory_version,
    validate_directory_lifetime,
)

from backend.app.services.directory_team_data import (
    DirectoryTeamData,
    DirectoryTeamDataError,
)

from backend.app.services.directory_credentials import (
    DirectoryCredentialError,
)

from backend.app.schemas.team_directory import (
    DirectoryValidationError,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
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

    builder = DirectorySnapshotBuilder(
        db,
        MagicMock(),
    )

    builder.team_service = MagicMock()

    builder.credential_service = MagicMock()

    team = {
        "team_id": str(uuid4()),
        "organization_name": "ရန်ကုန် ကယ်ဆယ်ရေးအဖွဲ့",
        "coverage_township_ids": [
            "TOWNSHIP-A",
        ],
        "resources": [
            "ambulance",
        ],
        "availability": "available",
        "availability_reported_at_ms": to_unix_ms(NOW),
        "devices": [],
    }

    devices = [
        {
            "device_id": "b" * 64,
            "credential_jws": "abc.def.ghi",
        },
        {
            "device_id": "a" * 64,
            "credential_jws": "abc.def.xyz",
        },
    ]

    trust_claims = {
        "expires_at_ms": to_unix_ms(NOW + timedelta(days=30)),
    }

    builder.team_service.load_team_data.return_value = DirectoryTeamData(
        boundary_dataset_version="test-v1",
        teams=[team],
    )

    builder.credential_service.load_verified_trust_bundle.return_value = trust_claims

    builder.credential_service.load_eligible_credentials.return_value = devices

    return SimpleNamespace(
        db=db,
        builder=builder,
        team=team,
        devices=devices,
        trust_claims=trust_claims,
    )


def build(
    context,
    *,
    version=1,
    lifetime=MAX_DIRECTORY_LIFETIME,
):

    return context.builder.build_claims(
        version=version,
        now=NOW,
        lifetime=lifetime,
    )


def test_valid_directory_snapshot(context):

    claims = build(context)

    assert claims["schema_version"] == 1

    assert claims["issuer"] == ("rescuelink-authority")

    assert claims["version"] == 1

    assert len(claims["teams"]) == 1

    assert len(claims["teams"][0]["devices"]) == 2


def test_exact_directory_fields(context):

    claims = build(context)

    assert set(claims) == {
        "schema_version",
        "issuer",
        "version",
        "issued_at_ms",
        "expires_at_ms",
        "boundary_dataset_version",
        "teams",
    }


def test_snapshot_version(context):

    claims = build(
        context,
        version=42,
    )

    assert claims["version"] == 42


def test_boundary_dataset_version(context):

    claims = build(context)

    assert claims["boundary_dataset_version"] == ("test-v1")


def test_issue_timestamp(context):

    claims = build(context)

    assert claims["issued_at_ms"] == (to_unix_ms(NOW))


def test_default_lifetime(context):

    claims = build(context)

    assert claims["expires_at_ms"] == (to_unix_ms(NOW + timedelta(hours=48)))


def test_custom_lifetime(context):

    claims = build(
        context,
        lifetime=timedelta(hours=6),
    )

    assert claims["expires_at_ms"] == (to_unix_ms(NOW + timedelta(hours=6)))


def test_trust_bundle_limits_expiry(context):

    context.trust_claims["expires_at_ms"] = to_unix_ms(NOW + timedelta(hours=12))

    claims = build(context)

    assert claims["expires_at_ms"] == (context.trust_claims["expires_at_ms"])


def test_expired_trust_bundle_rejected(context):

    context.trust_claims["expires_at_ms"] = to_unix_ms(NOW)

    with pytest.raises(DirectorySnapshotError):

        build(context)


def test_sorted_devices(context):

    claims = build(context)

    devices = claims["teams"][0]["devices"]

    assert [device["device_id"] for device in devices] == [
        "a" * 64,
        "b" * 64,
    ]


def test_exact_credential_preserved(context):

    claims = build(context)

    assert claims["teams"][0]["devices"][0]["credential_jws"] == "abc.def.xyz"


def test_original_team_not_modified(context):

    original = deepcopy(context.team)

    build(context)

    assert context.team == original


def test_original_devices_not_modified(context):

    original = deepcopy(context.devices)

    build(context)

    assert context.devices == original


def test_empty_directory(context):

    context.builder.team_service.load_team_data.return_value = DirectoryTeamData(
        boundary_dataset_version="test-v1",
        teams=[],
    )

    claims = build(context)

    assert claims["teams"] == []

    context.builder.credential_service.load_verified_trust_bundle.assert_called_once()


def test_team_without_eligible_devices(context):

    context.builder.credential_service.load_eligible_credentials.return_value = []

    claims = build(context)

    assert len(claims["teams"]) == 1

    assert claims["teams"][0]["devices"] == []


def test_duplicate_team_rejected(context):

    context.builder.team_service.load_team_data.return_value = DirectoryTeamData(
        boundary_dataset_version="test-v1",
        teams=[
            context.team,
            context.team,
        ],
    )

    with pytest.raises(DirectorySnapshotError):

        build(context)


def test_duplicate_device_rejected(context):

    context.devices.append(deepcopy(context.devices[0]))

    with pytest.raises(DirectorySnapshotError):

        build(context)


def test_device_in_multiple_teams_rejected(context):

    second_team = deepcopy(context.team)

    second_team["team_id"] = str(uuid4())

    context.builder.team_service.load_team_data.return_value = DirectoryTeamData(
        boundary_dataset_version="test-v1",
        teams=[
            context.team,
            second_team,
        ],
    )

    with pytest.raises(DirectorySnapshotError):

        build(context)


def test_sorted_teams(context):

    first_team = deepcopy(context.team)

    second_team = deepcopy(context.team)

    first_team["team_id"] = "ffffffff-ffff-4fff-8fff-ffffffffffff"

    second_team["team_id"] = "00000000-0000-4000-8000-000000000001"

    context.builder.team_service.load_team_data.return_value = DirectoryTeamData(
        boundary_dataset_version="test-v1",
        teams=[
            first_team,
            second_team,
        ],
    )

    context.builder.credential_service.load_eligible_credentials.return_value = []

    claims = build(context)

    ids = [team["team_id"] for team in claims["teams"]]

    assert ids == sorted(ids)


def test_trust_failure_propagated(context):

    context.builder.credential_service.load_verified_trust_bundle.side_effect = (
        DirectoryCredentialError("Invalid trust bundle")
    )

    with pytest.raises(DirectoryCredentialError):

        build(context)

    context.builder.team_service.load_team_data.assert_not_called()


def test_team_data_failure_propagated(context):

    context.builder.team_service.load_team_data.side_effect = DirectoryTeamDataError(
        "Invalid team data"
    )

    with pytest.raises(DirectoryTeamDataError):

        build(context)


def test_credential_failure_propagated(context):

    context.builder.credential_service.load_eligible_credentials.side_effect = (
        DirectoryCredentialError("Credential service failed")
    )

    with pytest.raises(DirectoryCredentialError):

        build(context)


def test_invalid_final_schema_rejected(context):

    context.team["private_key"] = "private"

    with pytest.raises(DirectoryValidationError):

        build(context)


@pytest.mark.parametrize(
    "version",
    [
        0,
        -1,
        True,
        False,
        "1",
        None,
        2**63,
    ],
)
def test_invalid_version(version):

    with pytest.raises(DirectorySnapshotError):

        validate_directory_version(version)


@pytest.mark.parametrize(
    "version",
    [
        1,
        42,
        2**63 - 1,
    ],
)
def test_valid_version(version):

    validate_directory_version(version)


@pytest.mark.parametrize(
    "lifetime",
    [
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(microseconds=1),
        timedelta(hours=49),
        48,
        "48",
        None,
    ],
)
def test_invalid_lifetime(lifetime):

    with pytest.raises(DirectorySnapshotError):

        validate_directory_lifetime(lifetime)


@pytest.mark.parametrize(
    "lifetime",
    [
        timedelta(milliseconds=1),
        timedelta(hours=1),
        timedelta(hours=24),
        timedelta(hours=48),
    ],
)
def test_valid_lifetime(lifetime):

    validate_directory_lifetime(lifetime)


def test_naive_datetime_rejected(context):

    with pytest.raises(DirectorySnapshotError):

        context.builder.build_claims(
            version=1,
            now=NOW.replace(tzinfo=None),
        )


def test_millisecond_precision(context):

    claims = context.builder.build_claims(
        version=1,
        now=NOW.replace(microsecond=123456),
    )

    assert claims["issued_at_ms"] == (to_unix_ms(NOW) + 123)


def test_database_flush(context):

    build(context)

    context.db.flush.assert_called_once()


def test_no_database_commit(context):

    build(context)

    context.db.commit.assert_not_called()


def test_no_database_rollback(context):

    build(context)

    context.db.rollback.assert_not_called()


def test_same_time_used_by_services(context):

    build(context)

    context.builder.team_service.load_team_data.assert_called_once_with(now=NOW)

    context.builder.credential_service.load_verified_trust_bundle.assert_called_once_with(
        now=NOW
    )

    context.builder.credential_service.load_eligible_credentials.assert_called_once_with(
        team=context.team,
        now=NOW,
    )
