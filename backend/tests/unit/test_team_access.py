from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.schemas.team_access_request import (
    TeamAccessValidationError,
    validate_team_access_request,
)

from backend.app.services.team_access import (
    TeamAccessService,
    TeamAccessError,
    TeamNotFoundError,
    InvalidTeamTransitionError,
)


@pytest.fixture
def context():

    db = MagicMock()

    service = TeamAccessService(db)

    service.repository = MagicMock()

    team = SimpleNamespace(
        team_id=uuid4(),
        access_status="active",
    )

    authorize = MagicMock()

    db.scalars.return_value.all.return_value = []

    return db, service, team, authorize


@pytest.fixture
def suspend_payload():

    return {
        "action": "suspend",
        "reason": "Team under review",
    }


@pytest.fixture
def reinstate_payload():

    return {
        "action": "reinstate",
        "reason": "Verification completed",
    }


@pytest.mark.parametrize(
    "action",
    ["suspend", "reinstate"],
)
def test_valid_action(action):

    result = validate_team_access_request(
        {
            "action": action,
            "reason": "Valid reason",
        }
    )

    assert result.action == action


@pytest.mark.parametrize(
    "action",
    ["revoke", "active", "", None, 123],
)
def test_invalid_action(action):

    with pytest.raises(TeamAccessValidationError):

        validate_team_access_request(
            {
                "action": action,
                "reason": "Valid reason",
            }
        )


@pytest.mark.parametrize(
    "reason",
    ["", "   ", None, 123, "a" * 2001, "\x00"],
)
def test_invalid_reason(reason):

    with pytest.raises(TeamAccessValidationError):

        validate_team_access_request(
            {
                "action": "suspend",
                "reason": reason,
            }
        )


def test_missing_field():

    with pytest.raises(TeamAccessValidationError):

        validate_team_access_request(
            {
                "action": "suspend",
            }
        )


def test_extra_field():

    with pytest.raises(TeamAccessValidationError):

        validate_team_access_request(
            {
                "action": "suspend",
                "reason": "Valid reason",
                "admin_id": str(uuid4()),
            }
        )


def test_suspend_active_team(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    db.scalar.side_effect = [
        team,
        None,
    ]

    result = service.change_access(
        team_id=team.team_id,
        admin_id=uuid4(),
        payload=suspend_payload,
        authorize_team=authorize,
    )

    assert result.previous_status == "active"

    assert result.access_status == "suspended"

    assert team.access_status == "suspended"

    assert result.revoked_credential_count == 0

    authorize.assert_called_once_with(team.team_id)

    db.commit.assert_not_called()


def test_suspend_revokes_credentials(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    credentials = [
        SimpleNamespace(credential_id=uuid4()),
        SimpleNamespace(credential_id=uuid4()),
    ]

    db.scalars.return_value.all.return_value = credentials

    db.scalar.side_effect = [
        team,
        None,
        None,
        None,
    ]

    admin_id = uuid4()

    result = service.change_access(
        team_id=team.team_id,
        admin_id=admin_id,
        payload=suspend_payload,
        authorize_team=authorize,
    )

    assert result.revoked_credential_count == 2

    calls = service.repository.add_revocation.call_args_list

    records = [call.args[0] for call in calls]

    assert {record.credential_id for record in records} == {
        credential.credential_id for credential in credentials
    }

    assert all(record.target_type == "credential" for record in records)

    assert all(record.admin_id == admin_id for record in records)


def test_skip_existing_credential_revocation(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    credential = SimpleNamespace(credential_id=uuid4())

    db.scalars.return_value.all.return_value = [credential]

    existing = SimpleNamespace(revocation_id=uuid4())

    db.scalar.side_effect = [
        team,
        None,
        existing,
    ]

    result = service.change_access(
        team_id=team.team_id,
        admin_id=uuid4(),
        payload=suspend_payload,
        authorize_team=authorize,
    )

    assert result.revoked_credential_count == 0

    service.repository.add_revocation.assert_not_called()


def test_reinstate_suspended_team(
    context,
    reinstate_payload,
):

    db, service, team, authorize = context

    team.access_status = "suspended"

    db.scalar.side_effect = [
        team,
        None,
    ]

    result = service.change_access(
        team_id=team.team_id,
        admin_id=uuid4(),
        payload=reinstate_payload,
        authorize_team=authorize,
    )

    assert result.previous_status == "suspended"

    assert result.access_status == "active"

    assert result.revoked_credential_count == 0

    db.delete.assert_not_called()

    db.scalars.assert_not_called()

    service.repository.add_revocation.assert_not_called()


@pytest.mark.parametrize(
    "state,action",
    [
        ("active", "reinstate"),
        ("suspended", "suspend"),
        ("revoked", "suspend"),
        ("revoked", "reinstate"),
    ],
)
def test_invalid_transition(
    context,
    state,
    action,
):

    db, service, team, authorize = context

    team.access_status = state

    db.scalar.side_effect = [
        team,
        None,
    ]

    with pytest.raises(InvalidTeamTransitionError):

        service.change_access(
            team_id=team.team_id,
            admin_id=uuid4(),
            payload={
                "action": action,
                "reason": "Test transition",
            },
            authorize_team=authorize,
        )

    assert team.access_status == state

    service.repository.add_revocation.assert_not_called()


def test_permanent_revocation_blocks_reinstatement(
    context,
    reinstate_payload,
):

    db, service, team, authorize = context

    team.access_status = "suspended"

    db.scalar.side_effect = [
        team,
        SimpleNamespace(revocation_id=uuid4()),
    ]

    with pytest.raises(InvalidTeamTransitionError):

        service.change_access(
            team_id=team.team_id,
            admin_id=uuid4(),
            payload=reinstate_payload,
            authorize_team=authorize,
        )


def test_team_not_found(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    db.scalar.return_value = None

    with pytest.raises(TeamNotFoundError):

        service.change_access(
            team_id=team.team_id,
            admin_id=uuid4(),
            payload=suspend_payload,
            authorize_team=authorize,
        )


def test_unauthorized_admin(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    db.scalar.return_value = team

    authorize.side_effect = PermissionError("Forbidden")

    with pytest.raises(PermissionError):

        service.change_access(
            team_id=team.team_id,
            admin_id=uuid4(),
            payload=suspend_payload,
            authorize_team=authorize,
        )

    assert team.access_status == "active"

    service.repository.add_revocation.assert_not_called()


def test_invalid_admin_id(
    context,
    suspend_payload,
):

    db, service, team, authorize = context

    with pytest.raises(TeamAccessError):

        service.change_access(
            team_id=team.team_id,
            admin_id="invalid",
            payload=suspend_payload,
            authorize_team=authorize,
        )

    db.scalar.assert_not_called()


@pytest.mark.parametrize(
    "state",
    ["active", "suspended"],
)
def test_permanent_team_revocation(
    context,
    state,
):

    db, service, team, authorize = context

    team.access_status = state

    db.scalar.side_effect = [
        team,
        None,
    ]

    admin_id = uuid4()

    result = service.revoke_team(
        admin_id=admin_id,
        payload={
            "target_type": "team",
            "target_id": str(team.team_id),
            "reason": "Authorization withdrawn",
        },
        authorize_team=authorize,
    )

    assert team.access_status == "revoked"

    assert result.target_type == "team"

    assert result.team_id == team.team_id

    assert result.admin_id == admin_id

    assert result.credential_id is None

    assert result.device_id is None

    assert result.issuer_kid is None

    service.repository.add_revocation.assert_called_once_with(result)

    db.commit.assert_not_called()


def test_duplicate_team_revocation(context):

    db, service, team, authorize = context

    team.access_status = "revoked"

    existing = SimpleNamespace(
        revocation_id=uuid4(),
        team_id=team.team_id,
    )

    db.scalar.side_effect = [
        team,
        existing,
    ]

    result = service.revoke_team(
        admin_id=uuid4(),
        payload={
            "target_type": "team",
            "target_id": str(team.team_id),
            "reason": "Repeated request",
        },
        authorize_team=authorize,
    )

    assert result is existing

    service.repository.add_revocation.assert_not_called()


def test_revoked_team_without_record(context):

    db, service, team, authorize = context

    team.access_status = "revoked"

    db.scalar.side_effect = [
        team,
        None,
    ]

    with pytest.raises(InvalidTeamTransitionError):

        service.revoke_team(
            admin_id=uuid4(),
            payload={
                "target_type": "team",
                "target_id": str(team.team_id),
                "reason": "Repeated request",
            },
            authorize_team=authorize,
        )


def test_wrong_revocation_target(context):

    db, service, team, authorize = context

    with pytest.raises(TeamAccessError):

        service.revoke_team(
            admin_id=uuid4(),
            payload={
                "target_type": "device",
                "target_id": "a" * 64,
                "reason": "Wrong target",
            },
            authorize_team=authorize,
        )

    db.scalar.assert_not_called()
