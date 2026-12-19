import hashlib

from datetime import datetime, timezone
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from sqlalchemy.orm import Session

from backend.app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)

from backend.app.crypto.identity import (
    derive_device_id,
)

from backend.app.crypto.jws import (
    verify_compact_jws,
    JWSValidationError,
    CREDENTIAL_TYPE,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.trust_bundle import (
    verify_trust_bundle,
    resolve_operational_key,
    TrustBundleError,
)

from backend.app.repositories.directory_devices import (
    DirectoryDeviceRepository,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.services.credential_signing import (
    CREDENTIAL_ISSUER,
    CREDENTIAL_SCHEMA_VERSION,
    RESCUE_PERMISSIONS,
    MAX_CREDENTIAL_LIFETIME,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

from backend.app.schemas.team_directory import (
    validate_directory_team,
)


class DirectoryCredentialError(ValueError):
    pass


class DirectoryCredentialService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
    ):

        self.db = db

        self.trusted_root = trusted_root

        self.repository = DirectoryDeviceRepository(db)

        self.snapshots = OfflineSecurityRepository(db)

    def load_verified_trust_bundle(
        self,
        *,
        now: datetime,
    ) -> dict:

        snapshot = self.snapshots.get_latest_snapshot("trust")

        if snapshot is None:

            raise DirectoryCredentialError("Trust bundle is unavailable")

        try:

            content_hash = hashlib.sha256(
                snapshot.signed_jws.encode("ascii")
            ).hexdigest()

            if content_hash != snapshot.content_hash:

                raise DirectoryCredentialError("Trust bundle content hash mismatch")

            claims = verify_trust_bundle(
                snapshot.signed_jws,
                trusted_root=self.trusted_root,
                now_ms=to_unix_ms(now),
            )

        except (
            TrustBundleError,
            JWSValidationError,
            UnicodeError,
        ) as error:

            raise DirectoryCredentialError("Invalid trust bundle") from error

        if (
            claims["version"] != snapshot.version
            or claims["issued_at_ms"] != to_unix_ms(snapshot.issued_at)
            or claims["expires_at_ms"] != to_unix_ms(snapshot.expires_at)
        ):

            raise DirectoryCredentialError("Trust bundle metadata mismatch")

        return claims

    def verify_device_credential(
        self,
        *,
        device,
        credential,
        team: dict,
        trust_claims: dict,
        now: datetime,
    ) -> bool:

        if credential is None:

            return False

        if device.device_status != "active":

            return False

        if str(device.team_id) != team["team_id"]:

            return False

        if credential.device_id != device.device_id:

            return False

        if not (
            credential.issued_at <= credential.not_before <= now < credential.expires_at
        ):

            return False

        if credential.expires_at - credential.issued_at > MAX_CREDENTIAL_LIFETIME:

            return False

        if self.repository.is_revoked(
            team_id=device.team_id,
            device_id=device.device_id,
            credential_id=credential.credential_id,
            issuer_kid=credential.issuer_kid,
            now=now,
        ):

            return False

        issuer = self.repository.get_issuer_key(
            kid=credential.issuer_kid,
        )

        if issuer is None:

            return False

        if issuer.purpose != "credential":

            return False

        if issuer.key_status not in {
            "active",
            "retired",
        }:

            return False

        if not (issuer.not_before <= credential.issued_at <= now < issuer.expires_at):

            return False

        if credential.expires_at > issuer.expires_at:

            return False

        try:

            trusted_key = resolve_operational_key(
                trust_claims,
                kid=credential.issuer_kid,
                purpose="credential",
                now_ms=to_unix_ms(now),
            )

            trusted_public_key = trusted_key.public_bytes_raw()
            key_record = next(
                key for key in trust_claims["keys"]
                if key["kid"] == credential.issuer_kid
            )
            if trusted_public_key != issuer.public_key:
                return False
            if (
                to_unix_ms(credential.issued_at) < key_record["not_before_ms"]
                or to_unix_ms(credential.expires_at) > key_record["expires_at_ms"]
            ):
                return False
            verification_key = trusted_key

            claims = verify_compact_jws(
                credential.credential_jws,
                {credential.issuer_kid: verification_key},
                expected_type=CREDENTIAL_TYPE,
            )

            fingerprint = derive_device_id(
                device.signing_public_key,
                device.exchange_public_key,
            )

        except (
            TrustBundleError,
            JWSValidationError,
            ValueError,
            TypeError,
        ):

            return False

        if fingerprint != device.device_id:

            return False

        expected_claims = {
            "schema_version": CREDENTIAL_SCHEMA_VERSION,
            "issuer": CREDENTIAL_ISSUER,
            "credential_id": str(credential.credential_id),
            "team_id": team["team_id"],
            "organization_name": team["organization_name"],
            "device_id": device.device_id,
            "device_public_keys": {
                "s": b64url_encode(device.signing_public_key),
                "x": b64url_encode(device.exchange_public_key),
            },
            "coverage_township_ids": sorted(team["coverage_township_ids"]),
            "permissions": list(RESCUE_PERMISSIONS),
            "issued_at_ms": to_unix_ms(credential.issued_at),
            "not_before_ms": to_unix_ms(credential.not_before),
            "expires_at_ms": to_unix_ms(credential.expires_at),
        }

        if type(claims.get("schema_version")) is not int:

            return False

        for field in (
            "issued_at_ms",
            "not_before_ms",
            "expires_at_ms",
        ):

            if type(claims.get(field)) is not int:

                return False

        if claims != expected_claims:

            return False

        if claims != credential.claims:

            return False

        return True

    def load_eligible_credentials(
        self,
        *,
        team: dict,
        now: datetime | None = None,
    ) -> list[dict]:

        if now is None:

            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.utcoffset() is None:

            raise DirectoryCredentialError("Invalid verification time")

        now = now.astimezone(timezone.utc)

        validate_directory_team(
            team,
            issued_at_ms=to_unix_ms(now),
        )

        team_id = UUID(team["team_id"])

        self.db.flush()

        trust_claims = self.load_verified_trust_bundle(
            now=now,
        )

        devices = self.repository.get_active_devices(
            team_id=team_id,
        )

        records = []

        seen_devices = set()

        for device in devices:

            if device.device_id in seen_devices:

                raise DirectoryCredentialError("Duplicate authoritative device")

            seen_devices.add(device.device_id)

            credential = self.repository.get_latest_credential(
                device_id=device.device_id,
            )

            if not self.verify_device_credential(
                device=device,
                credential=credential,
                team=team,
                trust_claims=trust_claims,
                now=now,
            ):

                continue

            records.append(
                {
                    "device_id": device.device_id,
                    "credential_jws": (credential.credential_jws),
                }
            )

        records.sort(key=lambda record: record["device_id"])

        return records
