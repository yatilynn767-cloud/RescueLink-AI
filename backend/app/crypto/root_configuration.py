import os

from collections.abc import Mapping

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

ROOT_KID_ENV = "RESCUELINK_ROOT_KID"

ROOT_PUBLIC_KEY_ENV = "RESCUELINK_ROOT_PUBLIC_KEY"


class RootConfigurationError(ValueError):
    pass


def load_trusted_root(
    environment: Mapping[str, str] | None = None,
) -> TrustedRoot:

    if environment is None:
        environment = os.environ

    kid = environment.get(ROOT_KID_ENV)

    public_key = environment.get(ROOT_PUBLIC_KEY_ENV)

    if not isinstance(kid, str) or not kid:

        raise RootConfigurationError("Trusted root KID is not configured")

    if not isinstance(public_key, str) or not public_key:

        raise RootConfigurationError("Trusted root public key is not configured")

    if kid != kid.strip():

        raise RootConfigurationError("Invalid trusted root KID")

    if public_key != public_key.strip():

        raise RootConfigurationError("Invalid trusted root public key")

    try:

        return TrustedRoot.from_encoded_key(
            kid=kid,
            public_key=public_key,
        )

    except (ValueError, TypeError) as error:

        raise RootConfigurationError("Invalid trusted root configuration") from error
