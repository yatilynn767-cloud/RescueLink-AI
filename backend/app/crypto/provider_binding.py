from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
    PersistentEphemeralKeyProvider,
)
from app.crypto.transactional_key_store import (
    TransactionalKeySessionFactory,
)


def bind_key_provider(provider, db):

    if isinstance(
        provider,
        (
            PersistentSigningKeyProvider,
            PersistentEphemeralKeyProvider,
        ),
    ):
        bound = object.__new__(type(provider))

        store = object.__new__(
            type(provider.store_backend)
        )

        store.encryption = (
            provider.store_backend.encryption
        )

        store.session_factory = (
            TransactionalKeySessionFactory(db)
        )

        bound.store_backend = store

        return bound

    return provider


def is_transactional_provider(provider):

    return (
        isinstance(
            provider,
            (
                PersistentSigningKeyProvider,
                PersistentEphemeralKeyProvider,
            ),
        )
        and isinstance(
            provider.store_backend.session_factory,
            TransactionalKeySessionFactory,
        )
    )
