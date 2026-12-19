import hmac

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from backend.app.crypto.encoding import (
    b64url_encode,
)
from backend.app.crypto.identity import (
    derive_device_id,
)
from backend.app.crypto.jws import (
    sign_compact_jws,
    CREDENTIAL_TYPE,
)
from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)
from backend.app.models.credentials import (
    IssuerKey,
)

CREDENTIAL_ISSUER = "rescuelink-authority"

CREDENTIAL_SCHEMA_VERSION = 1

MAX_CREDENTIAL_LIFETIME = timedelta(days=7)

RESCUE_PERMISSIONS = (
    "sos:receive",
    "sos:acknowledge",
    "sos:on_the_way",
    "sos:rescued",
)


class CredentialSigningError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SignedCredential:

    credential_id: UUID
    issuer_kid: str
    credential_jws: str
    claims: dict
    issued_at: datetime
    not_before: datetime
    expires_at: datetime


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_unix_ms(value: datetime) -> int:

    if value.utcoffset() is None:
        raise CredentialSigningError("Timezone-aware datetime required")

    epoch = datetime(
        1970,
        1,
        1,
        tzinfo=timezone.utc,
    )

    return (value - epoch) // timedelta(milliseconds=1)


def create_signed_credential(
    *,
    team_id: UUID,
    organization_name: str,
    device_id: str,
    signing_public_key: bytes,
    exchange_public_key: bytes,
    coverage_township_ids: tuple[str, ...],
    issuer_key: IssuerKey,
    key_provider: InMemorySigningKeyProvider,
    now: datetime | None = None,
) -> SignedCredential:

    if now is None:
        now = utc_now()

    if now.utcoffset() is None:
        raise CredentialSigningError("Invalid timestamp")

    now = now.astimezone(timezone.utc)

    now = now.replace(microsecond=(now.microsecond // 1000) * 1000)

    if not isinstance(team_id, UUID):
        raise CredentialSigningError("Invalid team ID")

    if not isinstance(organization_name, str) or not organization_name.strip():
        raise CredentialSigningError("Invalid organization name")

    expected_device_id = derive_device_id(
        signing_public_key,
        exchange_public_key,
    )

    if (
        not isinstance(device_id, str)
        or not device_id.isascii()
        or not hmac.compare_digest(
            device_id,
            expected_device_id,
        )
    ):
        raise CredentialSigningError("Device fingerprint mismatch")

    if not coverage_township_ids:
        raise CredentialSigningError("Approved coverage required")

    for township_id in coverage_township_ids:

        if (
            not isinstance(township_id, str)
            or not township_id.strip()
            or township_id != township_id.strip()
        ):
            raise CredentialSigningError("Invalid township ID")

    coverage = sorted(set(coverage_township_ids))

    if issuer_key.purpose != "credential":
        raise CredentialSigningError("Incorrect issuer key purpose")

    if issuer_key.key_status != "active":
        raise CredentialSigningError("Issuer key is not active")

    if not (issuer_key.not_before <= now < issuer_key.expires_at):
        raise CredentialSigningError("Issuer key outside validity period")

    private_key = key_provider.get(
        issuer_key.private_key_reference,
        expected_kid=issuer_key.kid,
        expected_purpose="credential",
    )

    actual_public_key = private_key.public_key().public_bytes_raw()

    if not hmac.compare_digest(
        actual_public_key,
        issuer_key.public_key,
    ):
        raise CredentialSigningError("Issuer public key mismatch")

    expires_at = min(
        now + MAX_CREDENTIAL_LIFETIME,
        issuer_key.expires_at,
    )

    expires_at = expires_at.replace(microsecond=(expires_at.microsecond // 1000) * 1000)

    if expires_at <= now:
        raise CredentialSigningError("Invalid credential validity")

    credential_id = uuid4()

    claims = {
        "schema_version": CREDENTIAL_SCHEMA_VERSION,
        "issuer": CREDENTIAL_ISSUER,
        "credential_id": str(credential_id),
        "team_id": str(team_id),
        "organization_name": organization_name,
        "device_id": device_id,
        "device_public_keys": {
            "s": b64url_encode(signing_public_key),
            "x": b64url_encode(exchange_public_key),
        },
        "coverage_township_ids": coverage,
        "permissions": list(RESCUE_PERMISSIONS),
        "issued_at_ms": to_unix_ms(now),
        "not_before_ms": to_unix_ms(now),
        "expires_at_ms": to_unix_ms(expires_at),
    }

    credential_jws = sign_compact_jws(
        payload=claims,
        private_key=private_key,
        kid=issuer_key.kid,
        token_type=CREDENTIAL_TYPE,
    )

    return SignedCredential(
        credential_id=credential_id,
        issuer_kid=issuer_key.kid,
        credential_jws=credential_jws,
        claims=claims,
        issued_at=now,
        not_before=now,
        expires_at=expires_at,
    )
