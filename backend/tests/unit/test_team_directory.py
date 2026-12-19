from copy import deepcopy
from uuid import uuid4

import pytest

from backend.app.schemas.team_directory import (
    DirectoryValidationError,
    validate_directory_claims,
)

NOW_MS = 1798761600000


@pytest.fixture
def claims():

    return {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": NOW_MS,
        "expires_at_ms": NOW_MS + 86400000,
        "boundary_dataset_version": "test-v1",
        "teams": [
            {
                "team_id": str(uuid4()),
                "organization_name": "ရန်ကုန် ကယ်ဆယ်ရေးအဖွဲ့",
                "coverage_township_ids": [
                    "TEST-TOWNSHIP-001",
                ],
                "resources": [
                    "ambulance",
                ],
                "availability": "available",
                "availability_reported_at_ms": NOW_MS,
                "devices": [
                    {
                        "device_id": "a" * 64,
                        "credential_jws": "abc.def.ghi",
                    },
                ],
            },
        ],
    }


def validate(claims):

    validate_directory_claims(
        claims,
        now_ms=NOW_MS,
    )


def test_valid_directory(claims):

    validate(claims)


def test_empty_directory(claims):

    claims["teams"] = []

    validate(claims)


def test_optional_resources(claims):

    del claims["teams"][0]["resources"]

    validate(claims)


def test_empty_devices(claims):

    claims["teams"][0]["devices"] = []

    validate(claims)


def test_unknown_availability(claims):

    team = claims["teams"][0]

    team["availability"] = "unknown"

    team["availability_reported_at_ms"] = None

    validate(claims)


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("issuer", "unknown"),
        ("version", 0),
        ("version", -1),
        ("version", True),
        ("version", "1"),
        ("version", 2**63),
        ("issued_at_ms", NOW_MS + 1),
        ("issued_at_ms", -1),
        ("expires_at_ms", NOW_MS),
        ("expires_at_ms", NOW_MS - 1),
        ("expires_at_ms", "invalid"),
        ("boundary_dataset_version", ""),
        ("boundary_dataset_version", None),
        ("teams", {}),
        ("teams", None),
    ],
)
def test_invalid_directory_claim(
    claims,
    field,
    value,
):

    claims[field] = value

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_missing_directory_field(claims):

    del claims["version"]

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_extra_directory_field(claims):

    claims["extra"] = True

    with pytest.raises(DirectoryValidationError):

        validate(claims)


@pytest.mark.parametrize(
    "field,value",
    [
        ("team_id", "invalid"),
        ("organization_name", ""),
        ("organization_name", "   "),
        ("organization_name", "Team\x00"),
        ("coverage_township_ids", []),
        ("coverage_township_ids", "township"),
        ("coverage_township_ids", ["A", "A"]),
        ("coverage_township_ids", [None]),
        ("resources", "ambulance"),
        ("resources", ["", "ambulance"]),
        ("availability", "invalid"),
        ("availability", []),
        ("availability_reported_at_ms", -1),
        ("availability_reported_at_ms", NOW_MS + 1),
        ("availability_reported_at_ms", None),
        ("devices", {}),
    ],
)
def test_invalid_team_field(
    claims,
    field,
    value,
):

    claims["teams"][0][field] = value

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_missing_team_field(claims):

    del claims["teams"][0]["organization_name"]

    with pytest.raises(DirectoryValidationError):

        validate(claims)


@pytest.mark.parametrize(
    "field",
    [
        "phone_number",
        "password",
        "private_key",
        "identity_evidence",
    ],
)
def test_private_team_fields_rejected(
    claims,
    field,
):

    claims["teams"][0][field] = "private"

    with pytest.raises(DirectoryValidationError):

        validate(claims)


@pytest.mark.parametrize(
    "device_id",
    [
        "",
        "invalid",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        None,
    ],
)
def test_invalid_device_id(
    claims,
    device_id,
):

    claims["teams"][0]["devices"][0]["device_id"] = device_id

    with pytest.raises(DirectoryValidationError):

        validate(claims)


@pytest.mark.parametrize(
    "credential",
    [
        "",
        "abc",
        "abc.def",
        "abc..ghi",
        "abc.def.ghi.extra",
        "abc=.def.ghi",
        None,
    ],
)
def test_invalid_credential_format(
    claims,
    credential,
):

    claims["teams"][0]["devices"][0]["credential_jws"] = credential

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_extra_device_field(claims):

    claims["teams"][0]["devices"][0]["private_key"] = "private"

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_duplicate_team(claims):

    claims["teams"].append(deepcopy(claims["teams"][0]))

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_duplicate_device(claims):

    devices = claims["teams"][0]["devices"]

    devices.append(deepcopy(devices[0]))

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_device_in_multiple_teams(claims):

    second_team = deepcopy(claims["teams"][0])

    second_team["team_id"] = str(uuid4())

    claims["teams"].append(second_team)

    with pytest.raises(DirectoryValidationError):

        validate(claims)


def test_expired_directory(claims):

    with pytest.raises(DirectoryValidationError):

        validate_directory_claims(
            claims,
            now_ms=claims["expires_at_ms"],
        )


def test_validation_does_not_modify_claims(
    claims,
):

    original = deepcopy(claims)

    validate(claims)

    assert claims == original
