import time

from dataclasses import dataclass, field
from threading import RLock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)


class KeyNotFoundError(ValueError):
    pass


class KeyStorageError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EphemeralKeyEntry:
    private_key: X25519PrivateKey = field(repr=False)
    expires_at_ms: int


class InMemoryEphemeralKeyProvider:

    def __init__(self):
        self._keys: dict[str, EphemeralKeyEntry] = {}
        self._lock = RLock()

    @staticmethod
    def _now_ms() -> int:
        return time.time_ns() // 1_000_000

    def store(
        self,
        private_key: X25519PrivateKey,
        expires_at_ms: int,
    ) -> str:

        if not isinstance(private_key, X25519PrivateKey):
            raise TypeError("Expected X25519 private key")

        with self._lock:
            self.cleanup_expired()

            if expires_at_ms <= self._now_ms():
                raise ValueError("Cannot store expired key")

            reference = f"ephemeral:{uuid4()}"

            self._keys[reference] = EphemeralKeyEntry(
                private_key=private_key,
                expires_at_ms=expires_at_ms,
            )

            return reference

    def get(
        self,
        reference: str,
    ) -> X25519PrivateKey:

        with self._lock:
            self.cleanup_expired()

            entry = self._keys.get(reference)

            if entry is None:
                raise KeyNotFoundError("Ephemeral key unavailable")

            return entry.private_key

    def delete(self, reference: str) -> None:

        with self._lock:
            self._keys.pop(reference, None)

    def cleanup_expired(self) -> int:

        with self._lock:
            now = self._now_ms()

            expired = [
                reference
                for reference, entry in self._keys.items()
                if entry.expires_at_ms <= now
            ]

            for reference in expired:
                del self._keys[reference]

            return len(expired)
