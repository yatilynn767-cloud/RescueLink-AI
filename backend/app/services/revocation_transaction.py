import logging

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)

from backend.app.services.revocation_snapshot_publication import (
    RevocationSnapshotPublicationService,
)

logger = logging.getLogger(__name__)


class RevocationTransactionError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class RevocationTransactionResult:

    mutation_result: dict[str, Any]

    publication_status: str

    snapshot_version: int | None

    @property
    def published(self) -> bool:

        return self.publication_status == "published"


class RevocationTransactionCoordinator:

    def __init__(
        self,
        db: Session,
        trusted_root: TrustedRoot,
        key_provider: InMemorySigningKeyProvider,
    ):

        self.db = db

        self.publication_service = RevocationSnapshotPublicationService(
            db,
            trusted_root,
            key_provider,
        )

    def execute(
        self,
        *,
        mutate: Callable[[], dict[str, Any]],
        record_pending: Callable[
            [dict[str, Any]],
            None,
        ],
        record_outcome: Callable[
            [RevocationTransactionResult],
            None,
        ],
    ) -> RevocationTransactionResult:

        try:

            # Always acquire locks before mutation.

            self.publication_service.acquire_publication_locks()

            # Mutation must perform authorization,
            # validation and database changes.
            # It must not commit independently.

            mutation_result = mutate()

            if not isinstance(
                mutation_result,
                dict,
            ):

                raise RevocationTransactionError("Invalid mutation result")

            self.db.flush()

            try:

                # A failed publication must not
                # automatically discard revocation.

                with self.db.begin_nested():

                    snapshot = self.publication_service.stage_snapshot()

                    snapshot_version = snapshot.version

                    self.db.flush()

            except Exception:

                logger.exception("Revocation snapshot publication failed")

                # Must write a durable recovery
                # record in the outer transaction.

                record_pending(mutation_result)

                self.db.flush()

                result = RevocationTransactionResult(
                    mutation_result=mutation_result,
                    publication_status="pending",
                    snapshot_version=None,
                )

            else:

                result = RevocationTransactionResult(
                    mutation_result=mutation_result,
                    publication_status="published",
                    snapshot_version=snapshot_version,
                )

            # Audit and idempotency records
            # belong to the outer transaction.

            record_outcome(result)

            self.db.flush()

            self.db.commit()

            return result

        except Exception:

            self.db.rollback()

            raise
