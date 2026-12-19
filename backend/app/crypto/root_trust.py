import re

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.crypto.encoding import (
    b64url_decode,
    b64url_encode,
)

from backend.app.crypto.jws import (
    TRUST_TYPE,
    verify_compact_jws,
)


class RootTrustError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TrustedRoot:

    kid: str

    public_key: bytes

    def __post_init__(self):

        if not isinstance(self.kid, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}",
            self.kid,
        ):
            raise RootTrustError("Invalid root key ID")

        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise RootTrustError("Root public key must be 32 bytes")

        try:

            Ed25519PublicKey.from_public_bytes(self.public_key)

        except ValueError as exc:

            raise RootTrustError("Invalid root public key") from exc

    @classmethod
    def from_encoded_key(
        cls,
        *,
        kid: str,
        public_key: str,
    ) -> "TrustedRoot":

        try:

            raw_key = b64url_decode(
                public_key,
                expected_length=32,
            )

        except (ValueError, TypeError) as exc:

            raise RootTrustError("Invalid encoded root public key") from exc

        return cls(
            kid=kid,
            public_key=raw_key,
        )

    def to_public_record(self) -> dict:

        return {
            "kid": self.kid,
            "public_key": b64url_encode(self.public_key),
        }

    def verification_key(
        self,
    ) -> Ed25519PublicKey:

        return Ed25519PublicKey.from_public_bytes(self.public_key)

    def verify_trust_bundle_signature(
        self,
        trust_bundle_jws: str,
    ) -> dict:

        return verify_compact_jws(
            trust_bundle_jws,
            {self.kid: self.verification_key()},
            expected_type=TRUST_TYPE,
        )
