from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from sqlalchemy.orm import Session

from backend.app.crypto.jws import (
    REVOCATION_TYPE,
    sign_compact_jws,
    verify_compact_jws,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.models.offline_security import (
    SignedSnapshot,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.services.revocation_snapshot import (
    RevocationSnapshotBuilder,
    MAX_SNAPSHOT_LIFETIME,
    to_unix_ms,
)

from backend.app.services.snapshot_version import (
    SnapshotVersionService,
)

from backend.app.services.trusted_signing_key import (
    TrustedSigningKeyService,
)


class SnapshotPublicationError(ValueError):
    pass


def from_unix_ms(
    value: int,
) -> datetime:

    epoch = datetime(
        1970,
        1,
        1,
        tzinfo=timezone.utc,
    )

    return epoch + timedelta(milliseconds=value)


class RevocationSnapshotPublicationService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):

        self.db = db

        self.repository = OfflineSecurityRepository(db)

        self.version_service = SnapshotVersionService(db)

        self.builder = RevocationSnapshotBuilder(db)

        self.signing_service = TrustedSigningKeyService(
            db,
            trusted_root,
            key_provider,
        )

    def acquire_publication_locks(
        self,
    ) -> None:

        self.version_service.acquire_lock("trust")

        self.version_service.acquire_lock("revocation")

    def stage_snapshot(
        self,
        *,
        now: datetime | None = None,
    ) -> SignedSnapshot:

        # The outer transaction must hold
        # these locks before any revocation mutation.

        self.acquire_publication_locks()

        if now is None:

            now = datetime.now(timezone.utc)

        now_ms = to_unix_ms(now)

        now = from_unix_ms(now_ms)

        version = self.version_service.allocate_next_version("revocation")

        signing_key = self.signing_service.select_key(
            purpose="revocation",
            now=now,
        )

        maximum_expiry_ms = now_ms + int(
            MAX_SNAPSHOT_LIFETIME / timedelta(milliseconds=1)
        )

        expires_at_ms = min(
            maximum_expiry_ms,
            signing_key.valid_until_ms,
        )

        if expires_at_ms <= now_ms:

            raise SnapshotPublicationError("No valid snapshot lifetime")

        lifetime = timedelta(milliseconds=(expires_at_ms - now_ms))

        claims = self.builder.build_claims(
            version=version,
            now=now,
            lifetime=lifetime,
        )

        if signing_key.kid in claims["revoked_issuer_kids"]:

            raise SnapshotPublicationError("Cannot sign using a revoked key")

        token = sign_compact_jws(
            claims,
            signing_key.private_key,
            kid=signing_key.kid,
            token_type=REVOCATION_TYPE,
        )

        verification_key = Ed25519PublicKey.from_public_bytes(signing_key.public_key)

        verified_claims = verify_compact_jws(
            token,
            {
                signing_key.kid: verification_key,
            },
            expected_type=REVOCATION_TYPE,
        )

        if verified_claims != claims:

            raise SnapshotPublicationError("Signed snapshot verification failed")

        published_at = datetime.now(timezone.utc)

        if to_unix_ms(published_at) >= claims["expires_at_ms"]:

            raise SnapshotPublicationError("Snapshot expired before persistence")

        snapshot = SignedSnapshot(
            snapshot_type="revocation",
            version=version,
            signed_jws=token,
            content_hash=sha256(token.encode("ascii")).hexdigest(),
            signing_kid=signing_key.kid,
            issued_at=from_unix_ms(claims["issued_at_ms"]),
            expires_at=from_unix_ms(claims["expires_at_ms"]),
            published_at=published_at,
        )

        self.repository.add_snapshot(snapshot)

        self.db.flush()

        return snapshot
