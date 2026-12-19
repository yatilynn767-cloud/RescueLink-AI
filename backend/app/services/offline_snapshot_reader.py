import hashlib

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from sqlalchemy import select
from sqlalchemy.orm import Session


from backend.app.crypto.jws import (
    DIRECTORY_TYPE,
    REVOCATION_TYPE,
    verify_compact_jws,
)

from backend.app.crypto.root_trust import TrustedRoot

from backend.app.crypto.trust_bundle import (
    verify_trust_bundle,
    resolve_operational_key,
)

from backend.app.models.credentials import IssuerKey

from backend.app.models.offline_security import Revocation

from backend.app.models.publication_jobs import PublicationJob

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

from backend.app.schemas.team_directory import (
    validate_directory_claims,
)

from backend.app.services.revocation_snapshot import (
    RevocationSnapshotBuilder,
    to_unix_ms,
)

from backend.app.services.snapshot_version import (
    SnapshotVersionService,
)

RESPONSE_FIELDS = {
    "trust": "trust_bundle_jws",
    "revocation": "revocation_snapshot_jws",
    "directory": "directory_jws",
}


class OfflineSnapshotError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class OfflineSnapshot:

    field: str
    token: str
    etag: str
    version: int


class OfflineSnapshotReader:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
    ):
        self.db = db
        self.trusted_root = trusted_root

        self.repository = OfflineSecurityRepository(db)

        self.versions = SnapshotVersionService(db)

    def _has_pending_jobs(
        self,
        snapshot_type: str,
    ) -> bool:

        statement = (
            select(PublicationJob.job_id)
            .where(
                PublicationJob.snapshot_type == snapshot_type,
                PublicationJob.status == "pending",
            )
            .limit(1)
        )

        return self.db.scalar(statement) is not None

    def _load_snapshot(
        self,
        snapshot_type: str,
        *,
        now: datetime,
    ):

        snapshot = self.repository.get_latest_snapshot(snapshot_type)

        if snapshot is None:
            raise OfflineSnapshotError("Snapshot unavailable")

        if not (snapshot.issued_at <= now < snapshot.expires_at):
            raise OfflineSnapshotError("Snapshot is not currently valid")

        digest = hashlib.sha256(snapshot.signed_jws.encode("ascii")).hexdigest()

        if digest != snapshot.content_hash:
            raise OfflineSnapshotError("Snapshot content mismatch")

        return snapshot

    def _check_metadata(
        self,
        snapshot,
        claims: dict,
    ) -> None:

        if (
            type(claims.get("version")) is not int
            or claims["version"] != snapshot.version
            or claims["issued_at_ms"] != to_unix_ms(snapshot.issued_at)
            or claims["expires_at_ms"] != to_unix_ms(snapshot.expires_at)
        ):
            raise OfflineSnapshotError("Snapshot metadata mismatch")

    def _verify_operational_snapshot(
        self,
        snapshot,
        *,
        purpose: str,
        token_type: str,
        trust_claims: dict,
        now: datetime,
    ) -> dict:

        trusted_public_key = resolve_operational_key(
            trust_claims,
            kid=snapshot.signing_kid,
            purpose=purpose,
            now_ms=to_unix_ms(now),
        )

        public_key = trusted_public_key.public_bytes_raw()
        trusted_key = next(item for item in trust_claims["keys"] if item["kid"] == snapshot.signing_kid)

        issuer = self.db.get(
            IssuerKey,
            snapshot.signing_kid,
            populate_existing=True,
        )

        if (
            issuer is None
            or issuer.purpose != purpose
            or issuer.key_status
            not in {
                "active",
                "retired",
            }
            or issuer.public_key != public_key
            or not (issuer.not_before <= snapshot.issued_at <= now < issuer.expires_at)
            or snapshot.expires_at > issuer.expires_at
        ):
            raise OfflineSnapshotError("Invalid snapshot issuer")

        revoked = self.db.scalar(
            select(Revocation.revocation_id)
            .where(
                Revocation.issuer_kid == snapshot.signing_kid,
                Revocation.effective_at <= now,
            )
            .limit(1)
        )

        if revoked is not None:
            raise OfflineSnapshotError("Snapshot issuer revoked")

        if (
            to_unix_ms(snapshot.issued_at) < trusted_key["not_before_ms"]
            or to_unix_ms(snapshot.expires_at) > trusted_key["expires_at_ms"]
            or to_unix_ms(snapshot.expires_at) > trust_claims["expires_at_ms"]
        ):
            raise OfflineSnapshotError("Snapshot exceeds trusted validity")

        claims = verify_compact_jws(
            snapshot.signed_jws,
            {
                snapshot.signing_kid: trusted_public_key,
            },
            expected_type=token_type,
        )

        self._check_metadata(
            snapshot,
            claims,
        )

        return claims

    def _verify_revocations(
        self,
        *,
        trust_claims: dict,
        now: datetime,
    ):

        if self._has_pending_jobs("revocation"):
            raise OfflineSnapshotError("Revocation publication pending")

        snapshot = self._load_snapshot(
            "revocation",
            now=now,
        )

        claims = self._verify_operational_snapshot(
            snapshot,
            purpose="revocation",
            token_type=REVOCATION_TYPE,
            trust_claims=trust_claims,
            now=now,
        )

        # Compare the signed snapshot with current
        # authoritative revocation records.

        expected = RevocationSnapshotBuilder(self.db).build_claims(
            version=snapshot.version,
            now=now,
        )

        if set(claims) != set(expected):
            raise OfflineSnapshotError("Invalid revocation fields")

        if (
            type(claims["schema_version"]) is not int
            or claims["schema_version"] != 1
            or claims["issuer"] != "rescuelink-authority"
            or snapshot.expires_at - snapshot.issued_at
            > timedelta(days=7)
        ):
            raise OfflineSnapshotError("Invalid revocation claims")

        for field in (
            "revoked_credentials",
            "revoked_devices",
            "revoked_issuer_kids",
            "revoked_teams",
            "suspended_teams",
        ):

            if claims[field] != expected[field]:
                raise OfflineSnapshotError("Revocation snapshot is outdated")

        return snapshot

    def read(
        self,
        snapshot_type: str,
    ) -> OfflineSnapshot:

        if snapshot_type not in RESPONSE_FIELDS:
            raise OfflineSnapshotError("Invalid snapshot type")

        self.versions.acquire_lock("trust")

        if snapshot_type != "trust":
            self.versions.acquire_lock("revocation")

        if snapshot_type == "directory":
            self.versions.acquire_lock("directory")

        now = datetime.now(timezone.utc)

        trust = self._load_snapshot(
            "trust",
            now=now,
        )

        trust_claims = verify_trust_bundle(
            trust.signed_jws,
            trusted_root=self.trusted_root,
            now_ms=to_unix_ms(now),
        )

        self._check_metadata(
            trust,
            trust_claims,
        )

        if trust.signing_kid != self.trusted_root.kid:
            raise OfflineSnapshotError("Unexpected root signing key")

        if snapshot_type == "trust":

            snapshot = trust

        elif snapshot_type == "revocation":

            snapshot = self._verify_revocations(
                trust_claims=trust_claims,
                now=now,
            )

        else:

            self._verify_revocations(
                trust_claims=trust_claims,
                now=now,
            )

            if self._has_pending_jobs("directory"):
                raise OfflineSnapshotError("Directory publication pending")

            snapshot = self._load_snapshot(
                "directory",
                now=now,
            )

            claims = self._verify_operational_snapshot(
                snapshot,
                purpose="directory",
                token_type=DIRECTORY_TYPE,
                trust_claims=trust_claims,
                now=now,
            )

            validate_directory_claims(
                claims,
                now_ms=to_unix_ms(now),
            )

        return OfflineSnapshot(
            field=RESPONSE_FIELDS[snapshot_type],
            token=snapshot.signed_jws,
            etag=f'"{snapshot.content_hash}"',
            version=snapshot.version,
        )
