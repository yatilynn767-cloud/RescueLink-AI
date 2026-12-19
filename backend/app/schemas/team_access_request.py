from dataclasses import dataclass
from enum import StrEnum


class TeamAccessValidationError(ValueError):
    pass


class TeamAccessAction(StrEnum):

    SUSPEND = "suspend"

    REINSTATE = "reinstate"


@dataclass(frozen=True, slots=True)
class TeamAccessRequest:

    action: TeamAccessAction

    reason: str


def validate_team_access_request(
    payload: dict,
) -> TeamAccessRequest:

    required_fields = {
        "action",
        "reason",
    }

    if not isinstance(payload, dict) or set(payload) != required_fields:

        raise TeamAccessValidationError("Invalid team access request fields")

    try:

        action = TeamAccessAction(payload["action"])

    except (ValueError, TypeError) as exc:

        raise TeamAccessValidationError("Unsupported team access action") from exc

    reason = payload["reason"]

    if not isinstance(reason, str):

        raise TeamAccessValidationError("Reason must be a string")

    reason = reason.strip()

    if not reason or len(reason) > 2000 or "\x00" in reason:

        raise TeamAccessValidationError("Invalid team access reason")

    return TeamAccessRequest(
        action=action,
        reason=reason,
    )
