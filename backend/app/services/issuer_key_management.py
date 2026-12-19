import re

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.crypto.provider_binding import (
    bind_key_provider,
    is_transactional_provider,
)

from app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
    VALID_KEY_PURPOSES,
)
from app.models.credentials import (
    IssuerKey,
)
from app.repositories.device_security import (
    DeviceSecurityRepository,
)

DEV_KEY_LIFETIME = timedelta(days=90)


class IssuerKeyManagementError(ValueError):
    pass


class IssuerKeyManagementService:

    def __init__(
        self,
        db: Session,
        key_provider: InMemorySigningKeyProvider,
    ):
        self.db = db
        self.repository = DeviceSecurityRepository(db)
        self.key_provider = bind_key_provider(
            key_provider, db
        )
        self.transactional_keys = (
            is_transactional_provider(self.key_provider)
        )

    def generate_development_key(
        self,
        *,
        purpose: str,
        development_mode: bool = False,
        kid: str | None = None,
    ) -> IssuerKey:

        if development_mode is not True:
            raise IssuerKeyManagementError("Development key generation disabled")

        if not isinstance(purpose, str) or purpose not in VALID_KEY_PURPOSES:
            raise IssuerKeyManagementError("Invalid key purpose")

        if kid is None:
            kid = f"test-{purpose}-{uuid4().hex}"

        if not isinstance(kid, str) or not re.fullmatch(
            r"test-[A-Za-z0-9_-]{1,100}",
            kid,
        ):
            raise IssuerKeyManagementError("Invalid development key ID")

        if self.repository.get_issuer_key(kid):
            raise IssuerKeyManagementError("Issuer key already exists")

        reference = None

        try:
            reference, public_key = self.key_provider.generate(
                kid=kid,
                purpose=purpose,
            )

            now = datetime.now(timezone.utc)

            issuer_key = IssuerKey(
                kid=kid,
                purpose=purpose,
                public_key=public_key,
                private_key_reference=reference,
                key_status="active",
                not_before=now,
                expires_at=now + DEV_KEY_LIFETIME,
            )

            self.repository.add_issuer_key(issuer_key)

            self.db.commit()

            return issuer_key

        except Exception:
            self.db.rollback()

            if reference and not self.transactional_keys:
                self.key_provider.delete(reference)

            raise

    def retire_development_key(
        self,
        *,
        kid: str,
        development_mode: bool = False,
    ) -> None:

        if development_mode is not True:
            raise IssuerKeyManagementError("Development key retirement disabled")

        if not isinstance(kid, str) or not kid.startswith("test-"):
            raise IssuerKeyManagementError("Not a development key")

        try:

            issuer_key = self.repository.get_issuer_key(
                kid,
                for_update=True,
            )

            if issuer_key is None:
                raise IssuerKeyManagementError("Issuer key not found")

            if issuer_key.key_status != "active":
                raise IssuerKeyManagementError("Only active keys can be retired")

            reference = issuer_key.private_key_reference

            issuer_key.key_status = "retired"

            issuer_key.retired_at = datetime.now(timezone.utc)

            self.repository.flush()

            if self.transactional_keys:
                self.key_provider.delete(reference)

            self.db.commit()

        except Exception:
            self.db.rollback()
            raise

        if not self.transactional_keys:
            self.key_provider.delete(reference)
