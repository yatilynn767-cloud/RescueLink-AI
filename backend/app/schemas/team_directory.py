import re

from uuid import UUID

DIRECTORY_SCHEMA_VERSION = 1

DIRECTORY_ISSUER = "rescuelink-authority"

DIRECTORY_TOKEN_TYPE = "rescuelink-team-directory+jws"

MAX_DIRECTORY_VERSION = 2**63 - 1

VALID_AVAILABILITY = {
    "available",
    "unavailable",
    "unknown",
}

DIRECTORY_FIELDS = {
    "schema_version",
    "issuer",
    "version",
    "issued_at_ms",
    "expires_at_ms",
    "boundary_dataset_version",
    "teams",
}

TEAM_REQUIRED_FIELDS = {
    "team_id",
    "organization_name",
    "coverage_township_ids",
    "availability",
    "availability_reported_at_ms",
    "devices",
}

TEAM_OPTIONAL_FIELDS = {
    "resources",
}

DEVICE_FIELDS = {
    "device_id",
    "credential_jws",
}

DEVICE_ID_PATTERN = re.compile(r"[0-9a-f]{64}")

JWS_PATTERN = re.compile(r"[A-Za-z0-9_-]+\." r"[A-Za-z0-9_-]+\." r"[A-Za-z0-9_-]+")


class DirectoryValidationError(ValueError):
    pass


def validate_text(
    value,
    *,
    field: str,
) -> str:

    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or any(
            ord(character) < 32
            or 127 <= ord(character) <= 159
            or 0xD800 <= ord(character) <= 0xDFFF
            for character in value
        )
    ):

        raise DirectoryValidationError(f"Invalid {field}")

    return value


def validate_uuid(
    value,
    *,
    field: str,
) -> str:

    if not isinstance(value, str):

        raise DirectoryValidationError(f"Invalid {field}")

    try:

        parsed = UUID(value)

    except ValueError as error:

        raise DirectoryValidationError(f"Invalid {field}") from error

    if str(parsed) != value:

        raise DirectoryValidationError(f"Non-canonical {field}")

    return value


def validate_timestamp(
    value,
    *,
    field: str,
) -> int:

    if type(value) is not int or not 0 <= value <= 2**63 - 1:

        raise DirectoryValidationError(f"Invalid {field}")

    return value


def validate_string_list(
    values,
    *,
    field: str,
    allow_empty: bool = True,
) -> None:

    if not isinstance(values, list):

        raise DirectoryValidationError(f"Invalid {field}")

    if not allow_empty and not values:

        raise DirectoryValidationError(f"Empty {field}")

    seen = set()

    for value in values:

        validate_text(
            value,
            field=field,
        )

        if value in seen:

            raise DirectoryValidationError(f"Duplicate value in {field}")

        seen.add(value)


def validate_directory_device(
    device,
) -> None:

    if not isinstance(device, dict) or set(device) != DEVICE_FIELDS:

        raise DirectoryValidationError("Invalid directory device fields")

    device_id = device["device_id"]

    if not isinstance(device_id, str) or DEVICE_ID_PATTERN.fullmatch(device_id) is None:

        raise DirectoryValidationError("Invalid device ID")

    credential = device["credential_jws"]

    if not isinstance(credential, str) or JWS_PATTERN.fullmatch(credential) is None:

        raise DirectoryValidationError("Invalid credential JWS format")


def validate_directory_team(
    team,
    *,
    issued_at_ms: int,
) -> None:

    if not isinstance(team, dict):

        raise DirectoryValidationError("Invalid directory team")

    fields = set(team)

    if not TEAM_REQUIRED_FIELDS.issubset(fields) or not fields.issubset(
        TEAM_REQUIRED_FIELDS | TEAM_OPTIONAL_FIELDS
    ):

        raise DirectoryValidationError("Invalid directory team fields")

    validate_uuid(
        team["team_id"],
        field="team_id",
    )

    validate_text(
        team["organization_name"],
        field="organization_name",
    )

    validate_string_list(
        team["coverage_township_ids"],
        field="coverage_township_ids",
        allow_empty=False,
    )

    if "resources" in team:

        validate_string_list(
            team["resources"],
            field="resources",
        )

    availability = team["availability"]

    if not isinstance(availability, str) or availability not in VALID_AVAILABILITY:

        raise DirectoryValidationError("Invalid team availability")

    reported_at = team["availability_reported_at_ms"]

    if reported_at is None:

        if availability != "unknown":

            raise DirectoryValidationError("Missing availability reporting time")

    else:

        validate_timestamp(
            reported_at,
            field="availability_reported_at_ms",
        )

        if reported_at > issued_at_ms:

            raise DirectoryValidationError("Future availability reporting time")

    devices = team["devices"]

    if not isinstance(devices, list):

        raise DirectoryValidationError("Invalid team devices")

    seen_devices = set()

    for device in devices:

        validate_directory_device(device)

        device_id = device["device_id"]

        if device_id in seen_devices:

            raise DirectoryValidationError("Duplicate team device")

        seen_devices.add(device_id)


def validate_directory_claims(
    claims,
    *,
    now_ms: int,
) -> None:

    validate_timestamp(
        now_ms,
        field="now_ms",
    )

    if not isinstance(claims, dict) or set(claims) != DIRECTORY_FIELDS:

        raise DirectoryValidationError("Invalid directory claims")

    if (
        type(claims["schema_version"]) is not int
        or claims["schema_version"] != DIRECTORY_SCHEMA_VERSION
    ):

        raise DirectoryValidationError("Unsupported directory schema")

    if claims["issuer"] != DIRECTORY_ISSUER:

        raise DirectoryValidationError("Invalid directory issuer")

    version = claims["version"]

    if type(version) is not int or not 1 <= version <= MAX_DIRECTORY_VERSION:

        raise DirectoryValidationError("Invalid directory version")

    issued_at_ms = validate_timestamp(
        claims["issued_at_ms"],
        field="issued_at_ms",
    )

    expires_at_ms = validate_timestamp(
        claims["expires_at_ms"],
        field="expires_at_ms",
    )

    if expires_at_ms <= issued_at_ms:

        raise DirectoryValidationError("Invalid directory validity period")

    if issued_at_ms > now_ms:

        raise DirectoryValidationError("Directory issued in the future")

    if now_ms >= expires_at_ms:

        raise DirectoryValidationError("Directory has expired")

    validate_text(
        claims["boundary_dataset_version"],
        field="boundary_dataset_version",
    )

    teams = claims["teams"]

    if not isinstance(teams, list):

        raise DirectoryValidationError("Invalid directory teams")

    seen_teams = set()

    seen_devices = set()

    for team in teams:

        validate_directory_team(
            team,
            issued_at_ms=issued_at_ms,
        )

        team_id = team["team_id"]

        if team_id in seen_teams:

            raise DirectoryValidationError("Duplicate directory team")

        seen_teams.add(team_id)

        for device in team["devices"]:

            device_id = device["device_id"]

            if device_id in seen_devices:

                raise DirectoryValidationError("Device belongs to multiple teams")

            seen_devices.add(device_id)
