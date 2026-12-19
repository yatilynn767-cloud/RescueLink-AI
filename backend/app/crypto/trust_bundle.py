import re

from time import time_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.crypto.encoding import (
    b64url_decode,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

TRUST_ISSUER = "rescuelink-authority"

TRUST_SCHEMA_VERSION = 1

MAX_TRUST_LIFETIME_MS = 90 * 24 * 60 * 60 * 1000

MAX_INT64 = (2**63) - 1

VALID_PURPOSES = {
    "credential",
    "revocation",
    "directory",
}

BUNDLE_FIELDS = {
    "schema_version",
    "issuer",
    "version",
    "issued_at_ms",
    "expires_at_ms",
    "keys",
}

KEY_FIELDS = {
    "kid",
    "purpose",
    "public_key",
    "not_before_ms",
    "expires_at_ms",
}


class TrustBundleError(ValueError):
    pass


def current_time_ms() -> int:

    return time_ns() // 1_000_000


def validate_integer(
    value,
    field_name: str,
) -> int:

    if type(value) is not int or value < 0 or value > MAX_INT64:
        raise TrustBundleError(f"Invalid {field_name}")

    return value


def validate_trust_bundle_claims(
    claims: dict,
    *,
    now_ms: int | None = None,
) -> dict:

    if now_ms is None:
        now_ms = current_time_ms()

    validate_integer(now_ms, "current time")

    if not isinstance(claims, dict) or set(claims) != BUNDLE_FIELDS:
        raise TrustBundleError("Invalid trust bundle fields")

    if (
        type(claims["schema_version"]) is not int
        or claims["schema_version"] != TRUST_SCHEMA_VERSION
    ):
        raise TrustBundleError("Unsupported schema version")

    if claims["issuer"] != TRUST_ISSUER:

        raise TrustBundleError("Invalid trust issuer")

    version = validate_integer(
        claims["version"],
        "version",
    )

    if version < 1:

        raise TrustBundleError("Version must be positive")

    issued_at = validate_integer(
        claims["issued_at_ms"],
        "issued_at_ms",
    )

    expires_at = validate_integer(
        claims["expires_at_ms"],
        "expires_at_ms",
    )

    if expires_at <= issued_at:

        raise TrustBundleError("Invalid trust validity period")

    if expires_at - issued_at > MAX_TRUST_LIFETIME_MS:
        raise TrustBundleError("Trust lifetime exceeds maximum")

    if issued_at > now_ms:

        raise TrustBundleError("Trust bundle issued in the future")

    if now_ms >= expires_at:

        raise TrustBundleError("Trust bundle expired")

    keys = claims["keys"]

    if not isinstance(keys, list):

        raise TrustBundleError("Keys must be an array")

    seen_kids = set()

    seen_public_keys = set()

    for key in keys:

        if not isinstance(key, dict) or set(key) != KEY_FIELDS:
            raise TrustBundleError("Invalid operational key fields")

        kid = key["kid"]

        if not isinstance(kid, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}",
            kid,
        ):
            raise TrustBundleError("Invalid operational key ID")

        if kid in seen_kids:

            raise TrustBundleError("Duplicate operational key ID")

        seen_kids.add(kid)

        purpose = key["purpose"]

        if not isinstance(purpose, str) or purpose not in VALID_PURPOSES:
            raise TrustBundleError("Invalid operational key purpose")

        try:

            raw_public_key = b64url_decode(
                key["public_key"],
                expected_length=32,
            )

            Ed25519PublicKey.from_public_bytes(raw_public_key)

        except (ValueError, TypeError) as exc:

            raise TrustBundleError("Invalid operational public key") from exc

        if raw_public_key in seen_public_keys:

            raise TrustBundleError("Operational key reuse is forbidden")

        seen_public_keys.add(raw_public_key)

        not_before = validate_integer(
            key["not_before_ms"],
            "key not_before_ms",
        )

        key_expires = validate_integer(
            key["expires_at_ms"],
            "key expires_at_ms",
        )

        if key_expires <= not_before:

            raise TrustBundleError("Invalid operational key validity")

    return claims


def verify_trust_bundle(
    token: str,
    *,
    trusted_root: TrustedRoot,
    now_ms: int | None = None,
) -> dict:

    claims = trusted_root.verify_trust_bundle_signature(token)

    validate_trust_bundle_claims(
        claims,
        now_ms=now_ms,
    )

    for key in claims["keys"]:

        if key["kid"] == trusted_root.kid:

            raise TrustBundleError("Root ID cannot be operational")

        raw_key = b64url_decode(
            key["public_key"],
            expected_length=32,
        )

        if raw_key == trusted_root.public_key:

            raise TrustBundleError("Root key cannot be operational")

    return claims


def validate_bundle_version(
    *,
    incoming_version: int,
    incoming_token: str,
    current_version: int,
    current_token: str,
) -> bool:

    if incoming_version < current_version:

        raise TrustBundleError("Trust bundle rollback detected")

    if incoming_version == current_version:

        if incoming_token != current_token:

            raise TrustBundleError("Conflicting trust bundle version")

        return False

    return True


def resolve_operational_key(
    claims: dict,
    *,
    kid: str,
    purpose: str,
    now_ms: int | None = None,
) -> Ed25519PublicKey:

    if now_ms is None:
        now_ms = current_time_ms()

    validate_trust_bundle_claims(
        claims,
        now_ms=now_ms,
    )

    for key in claims["keys"]:

        if key["kid"] != kid:
            continue

        if key["purpose"] != purpose:

            raise TrustBundleError("Operational key purpose mismatch")

        if not (key["not_before_ms"] <= now_ms < key["expires_at_ms"]):
            raise TrustBundleError("Operational key is not valid")

        return Ed25519PublicKey.from_public_bytes(
            b64url_decode(
                key["public_key"],
                expected_length=32,
            )
        )

    raise TrustBundleError("Unknown operational key")
