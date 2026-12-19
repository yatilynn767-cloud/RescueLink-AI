from datetime import datetime, timedelta, timezone
from hashlib import sha256

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.trust_bundle import (
    TrustBundleError,
    verify_trust_bundle,
    validate_bundle_version,
)

from backend.app.models.offline_security import (
    SignedSnapshot,
)

from backend.app.repositories.offline_security import (
    OfflineSecurityRepository,
)

TRUST_PUBLICATION_LOCK = 82470101


def from_unix_ms(value: int) -> datetime:

    return datetime(
        1970,
        1,
        1,
        tzinfo=timezone.utc,
    ) + timedelta(milliseconds=value)


class TrustBundlePublicationService:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
    ):

        self.db = db

        self.trusted_root = trusted_root

        self.repository = OfflineSecurityRepository(db)

    def publish(
        self,
        token: str,
    ) -> dict:

        try:

            self.db.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": TRUST_PUBLICATION_LOCK},
            )

            claims = verify_trust_bundle(
                token,
                trusted_root=self.trusted_root,
            )

            latest = self.repository.get_latest_snapshot("trust")

            if latest is not None:

                should_publish = validate_bundle_version(
                    incoming_version=(claims["version"]),
                    incoming_token=token,
                    current_version=(latest.version),
                    current_token=(latest.signed_jws),
                )

                if not should_publish:

                    self.db.commit()

                    return {
                        "version": claims["version"],
                        "trust_bundle_jws": token,
                    }

            snapshot = SignedSnapshot(
                snapshot_type="trust",
                version=claims["version"],
                signed_jws=token,
                content_hash=sha256(token.encode("ascii")).hexdigest(),
                signing_kid=(self.trusted_root.kid),
                issued_at=from_unix_ms(claims["issued_at_ms"]),
                expires_at=from_unix_ms(claims["expires_at_ms"]),
                published_at=datetime.now(timezone.utc),
            )

            self.repository.add_snapshot(snapshot)

            self.db.commit()

            return {
                "version": claims["version"],
                "trust_bundle_jws": token,
            }

        except Exception:

            self.db.rollback()

            raise

    def get_current_bundle(self) -> dict:

        snapshot = self.repository.get_latest_snapshot("trust")

        if snapshot is None:

            raise TrustBundleError("No published trust bundle")

        token = snapshot.signed_jws

        claims = verify_trust_bundle(
            token,
            trusted_root=self.trusted_root,
        )

        if claims["version"] != snapshot.version:
            raise TrustBundleError("Stored bundle version mismatch")

        actual_hash = sha256(token.encode("ascii")).hexdigest()

        if actual_hash != snapshot.content_hash:

            raise TrustBundleError("Stored bundle hash mismatch")

        return {
            "trust_bundle_jws": token,
        }
