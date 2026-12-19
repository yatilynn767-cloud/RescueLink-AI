from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.trust_bundle import (
    verify_trust_bundle,
    resolve_operational_key,
    TrustBundleError,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
    SigningKeyUnavailableError,
)

from backend.app.models.credentials import (
    IssuerKey,
)

from backend.app.models.offline_security import (
    Revocation,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.services.snapshot_version import (
    SnapshotVersionService,
)

from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)

VALID_SIGNING_PURPOSES = {
    "credential",
    "revocation",
    "directory",
}


class TrustedSigningKeyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TrustedSigningKey:

    kid: str

    purpose: str

    public_key: bytes

    valid_until_ms: int

    private_key: Ed25519PrivateKey = field(
        repr=False,
        compare=False,
    )


class TrustedSigningKeyService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):

        self.db = db

        self.trusted_root = trusted_root

        self.key_provider = key_provider

        self.repository = OfflineSecurityRepository(db)

        self.version_service = SnapshotVersionService(db)

    def _load_verified_trust_bundle(
        self,
        now_ms: int,
    ) -> dict:

        snapshot = self.repository.get_latest_snapshot("trust")

        if snapshot is None:

            raise TrustedSigningKeyError("No published trust bundle")

        actual_hash = sha256(snapshot.signed_jws.encode("ascii")).hexdigest()

        if not compare_digest(
            actual_hash,
            snapshot.content_hash,
        ):

            raise TrustedSigningKeyError("Trust bundle content mismatch")

        claims = verify_trust_bundle(
            snapshot.signed_jws,
            trusted_root=self.trusted_root,
            now_ms=now_ms,
        )

        if claims["version"] != snapshot.version:

            raise TrustedSigningKeyError("Trust bundle version mismatch")

        return claims

    def _is_revoked(
        self,
        kid: str,
        now: datetime,
    ) -> bool:

        record = self.db.scalar(
            select(Revocation).where(
                Revocation.target_type == "issuer_key",
                Revocation.issuer_kid == kid,
                Revocation.effective_at <= now,
            )
        )

        return record is not None

    def select_key(
        self,
        *,
        purpose: str,
        now: datetime | None = None,
    ) -> TrustedSigningKey:

        if purpose not in VALID_SIGNING_PURPOSES:

            raise TrustedSigningKeyError("Unsupported signing purpose")

        # Global lock order:
        # trust -> revocation -> directory
        # All participating writers must follow it.

        self.version_service.acquire_lock("trust")

        if now is None:

            now = datetime.now(timezone.utc)

        now_ms = to_unix_ms(now)

        claims = self._load_verified_trust_bundle(now_ms)

        self.db.flush()

        candidates = self.db.scalars(
            select(IssuerKey)
            .where(
                IssuerKey.purpose == purpose,
                IssuerKey.key_status == "active",
                IssuerKey.not_before <= now,
                IssuerKey.expires_at > now,
            )
            .order_by(
                IssuerKey.not_before.desc(),
                IssuerKey.kid,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()

        for candidate in candidates:

            if self._is_revoked(
                candidate.kid,
                now,
            ):

                continue

            try:

                trusted_public_key = resolve_operational_key(
                    claims,
                    kid=candidate.kid,
                    purpose=purpose,
                    now_ms=now_ms,
                )

            except TrustBundleError:

                continue

            trusted_public_bytes = trusted_public_key.public_bytes_raw()

            if not compare_digest(
                trusted_public_bytes,
                candidate.public_key,
            ):

                continue

            try:

                private_key = self.key_provider.get(
                    candidate.private_key_reference,
                    expected_kid=candidate.kid,
                    expected_purpose=purpose,
                )

            except SigningKeyUnavailableError:

                continue

            actual_public_bytes = private_key.public_key().public_bytes_raw()

            if not compare_digest(
                actual_public_bytes,
                trusted_public_bytes,
            ):

                continue

            trusted_record = next(
                item for item in claims["keys"] if item["kid"] == candidate.kid
            )

            valid_until_ms = min(
                claims["expires_at_ms"],
                trusted_record["expires_at_ms"],
                to_unix_ms(candidate.expires_at),
            )

            if valid_until_ms <= now_ms:

                continue

            return TrustedSigningKey(
                kid=candidate.kid,
                purpose=purpose,
                public_key=trusted_public_bytes,
                valid_until_ms=valid_until_ms,
                private_key=private_key,
            )

        raise TrustedSigningKeyError("No eligible trusted signing key")
