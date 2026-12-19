from dataclasses import dataclass, field
from threading import RLock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

VALID_KEY_PURPOSES = frozenset(
    {
        "credential",
        "revocation",
        "directory",
    }
)


class SigningKeyUnavailableError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SigningKeyEntry:

    kid: str
    purpose: str

    private_key: Ed25519PrivateKey = field(
        repr=False,
        compare=False,
    )


class InMemorySigningKeyProvider:

    def __init__(self):
        self._keys: dict[str, SigningKeyEntry] = {}
        self._lock = RLock()

    def generate(
        self,
        *,
        kid: str,
        purpose: str,
    ) -> tuple[str, bytes]:

        if not isinstance(kid, str) or not kid:
            raise ValueError("Invalid key ID")

        if purpose not in VALID_KEY_PURPOSES:
            raise ValueError("Invalid key purpose")

        with self._lock:

            if any(entry.kid == kid for entry in self._keys.values()):
                raise ValueError("Duplicate key ID")

            private_key = Ed25519PrivateKey.generate()

            reference = f"signing:{uuid4()}"

            self._keys[reference] = SigningKeyEntry(
                kid=kid,
                purpose=purpose,
                private_key=private_key,
            )

            public_key = private_key.public_key().public_bytes_raw()

            return reference, public_key

    def get(
        self,
        reference: str,
        *,
        expected_kid: str,
        expected_purpose: str,
    ) -> Ed25519PrivateKey:

        with self._lock:

            entry = self._keys.get(reference)

            if entry is None:
                raise SigningKeyUnavailableError("Signing key unavailable")

            if entry.kid != expected_kid:
                raise SigningKeyUnavailableError("Signing key ID mismatch")

            if entry.purpose != expected_purpose:
                raise SigningKeyUnavailableError("Signing key purpose mismatch")

            return entry.private_key

    def delete(self, reference: str) -> None:

        with self._lock:
            self._keys.pop(reference, None)
