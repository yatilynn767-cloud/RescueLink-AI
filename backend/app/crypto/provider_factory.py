import os

from app.crypto.key_encryption import load_master_key

from app.crypto.key_provider import (
    InMemoryEphemeralKeyProvider,
)
from app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
)
from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
    PersistentEphemeralKeyProvider,
)
from app.crypto.transactional_key_store import (
    TransactionalKeySessionFactory,
)


KEY_STORAGE_MODE_ENV = "RESCUELINK_KEY_STORAGE_MODE"


def get_key_storage_mode():

    mode = os.environ.get(
        KEY_STORAGE_MODE_ENV,
        "memory",
    )

    if mode not in {"memory", "persistent"}:
        raise RuntimeError("Invalid key storage mode")

    return mode


def create_signing_key_provider(db=None):

    if get_key_storage_mode() == "memory":
        return InMemorySigningKeyProvider()

    from app.db.session import SessionLocal

    factory = (
        SessionLocal
        if db is None
        else TransactionalKeySessionFactory(db)
    )

    return PersistentSigningKeyProvider(
        factory,
        load_master_key(),
    )


def create_ephemeral_key_provider(db=None):

    if get_key_storage_mode() == "memory":
        return InMemoryEphemeralKeyProvider()

    from app.db.session import SessionLocal

    factory = (
        SessionLocal
        if db is None
        else TransactionalKeySessionFactory(db)
    )

    return PersistentEphemeralKeyProvider(
        factory,
        load_master_key(),
    )
