import hashlib

from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from sqlalchemy.orm import Session

from backend.app.crypto.jws import (
    DIRECTORY_TYPE,
    sign_compact_jws,
    verify_compact_jws,
)
from backend.app.crypto.root_trust import TrustedRoot
from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)
from backend.app.models.offline_security import SignedSnapshot
from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)
from backend.app.schemas.team_directory import (
    validate_directory_claims,
)
from backend.app.services.directory_snapshot import (
    DirectorySnapshotBuilder,
    MAX_DIRECTORY_LIFETIME,
)
from backend.app.services.snapshot_version import (
    SnapshotVersionService,
)
from backend.app.services.trusted_signing_key import (
    TrustedSigningKeyService,
)
from backend.app.services.revocation_snapshot import (
    to_unix_ms,
)


class DirectoryPublicationError(ValueError):
    pass


def from_unix_ms(value: int) -> datetime:
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=value)


class DirectorySnapshotPublicationService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db

        self.repository = OfflineSecurityRepository(db)

        self.versions = SnapshotVersionService(db)

        self.builder = DirectorySnapshotBuilder(
            db,
            trusted_root,
        )

        self.signing_service = TrustedSigningKeyService(
            db,
            trusted_root,
            key_provider,
        )

    def acquire_publication_locks(self) -> None:

        self.versions.acquire_lock("trust")
        self.versions.acquire_lock("revocation")
        self.versions.acquire_lock("directory")

    def stage_snapshot(
        self,
        *,
        now: datetime | None = None,
    ) -> SignedSnapshot:

        self.acquire_publication_locks()

        if now is None:
            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise DirectoryPublicationError("Invalid directory publication time")

        now = now.astimezone(timezone.utc)

        now = now.replace(microsecond=(now.microsecond // 1000) * 1000)

        issued_at_ms = to_unix_ms(now)

        version = self.versions.allocate_next_version("directory")

        signing_key = self.signing_service.select_key(
            purpose="directory",
            now=now,
        )

        remaining_ms = signing_key.valid_until_ms - issued_at_ms

        if remaining_ms <= 0:
            raise DirectoryPublicationError("Directory signing key has expired")

        lifetime = min(
            MAX_DIRECTORY_LIFETIME,
            timedelta(milliseconds=remaining_ms),
        )

        claims = self.builder.build_claims(
            version=version,
            now=now,
            lifetime=lifetime,
        )

        if claims["version"] != version:
            raise DirectoryPublicationError("Directory version mismatch")

        if claims["issued_at_ms"] != issued_at_ms:
            raise DirectoryPublicationError("Directory issue time mismatch")

        if claims["expires_at_ms"] > signing_key.valid_until_ms:
            raise DirectoryPublicationError("Directory exceeds signing key validity")

        validate_directory_claims(
            claims,
            now_ms=issued_at_ms,
        )

        token = sign_compact_jws(
            claims,
            signing_key.private_key,
            kid=signing_key.kid,
            token_type=DIRECTORY_TYPE,
        )

        verification_key = Ed25519PublicKey.from_public_bytes(signing_key.public_key)

        verified_claims = verify_compact_jws(
            token,
            {
                signing_key.kid: verification_key,
            },
            expected_type=DIRECTORY_TYPE,
        )

        if verified_claims != claims:
            raise DirectoryPublicationError("Signed directory claims mismatch")

        published_at = datetime.now(timezone.utc)

        if to_unix_ms(published_at) >= claims["expires_at_ms"]:
            raise DirectoryPublicationError("Directory expired before publication")

        snapshot = SignedSnapshot(
            snapshot_type="directory",
            version=version,
            signed_jws=token,
            content_hash=hashlib.sha256(token.encode("ascii")).hexdigest(),
            signing_kid=signing_key.kid,
            issued_at=from_unix_ms(claims["issued_at_ms"]),
            expires_at=from_unix_ms(claims["expires_at_ms"]),
            published_at=published_at,
        )

        self.repository.add_snapshot(snapshot)

        self.db.flush()

        return snapshot

    def publish_snapshot(self) -> int:

        try:

            snapshot = self.stage_snapshot()

            version = snapshot.version

            self.db.commit()

            return version

        except Exception:

            self.db.rollback()

            raise
