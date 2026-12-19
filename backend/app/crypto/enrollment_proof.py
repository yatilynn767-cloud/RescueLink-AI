import hmac

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

"""Cryptographic verification of device enrollment proofs."""

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from .encoding import b64url_decode
from .identity import decode_signing_public_key

SIGNATURE_LENGTH = 64


def verify_ed25519_signature(
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify an Ed25519 signature using a raw public key."""

    if not isinstance(public_key, bytes):
        raise TypeError("Public key must be bytes")

    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")

    if not isinstance(signature, bytes):
        raise TypeError("Signature must be bytes")

    if len(public_key) != 32:
        return False

    if len(signature) != SIGNATURE_LENGTH:
        return False

    try:
        key = Ed25519PublicKey.from_public_bytes(public_key)
        key.verify(signature, message)
        return True

    except (InvalidSignature, ValueError):
        return False


def verify_encoded_signature(
    public_key: str,
    message: bytes,
    signature: str,
) -> bool:
    """Verify a signature encoded using unpadded Base64URL."""

    try:
        raw_public_key = decode_signing_public_key(public_key)

        raw_signature = b64url_decode(
            signature,
            expected_length=SIGNATURE_LENGTH,
        )

        return verify_ed25519_signature(
            raw_public_key,
            message,
            raw_signature,
        )

    except (ValueError, TypeError):
        return False


ENROLLMENT_TRANSCRIPT_PREFIX = "rescuelink:device-enrollment:v1"


def build_enrollment_transcript(
    challenge_id: str,
    team_id: str,
    device_id: str,
    nonce: str,
    server_x25519_public_key: str,
) -> bytes:
    """Build the canonical device enrollment transcript."""

    fields = (
        challenge_id,
        team_id,
        device_id,
        nonce,
        server_x25519_public_key,
    )

    for field in fields:
        if not isinstance(field, str):
            raise TypeError("Transcript fields must be strings")

        if not field:
            raise ValueError("Transcript fields cannot be empty")

        if not field.isascii():
            raise ValueError("Transcript fields must be ASCII")

        if any(ord(char) < 33 or ord(char) > 126 for char in field):
            raise ValueError("Invalid transcript characters")

    if len(device_id) != 64 or any(
        char not in "0123456789abcdef" for char in device_id
    ):
        raise ValueError("Invalid device ID")

    b64url_decode(nonce, expected_length=32)

    b64url_decode(
        server_x25519_public_key,
        expected_length=32,
    )

    transcript = "\n".join((ENROLLMENT_TRANSCRIPT_PREFIX, *fields))

    return transcript.encode("ascii")


X25519_KEY_LENGTH = 32


def generate_exchange_private_key() -> X25519PrivateKey:
    """Generate a new X25519 private key."""

    return X25519PrivateKey.generate()


def get_exchange_public_key(
    private_key: X25519PrivateKey,
) -> bytes:
    """Return the raw X25519 public key."""

    if not isinstance(private_key, X25519PrivateKey):
        raise TypeError("Expected X25519 private key")

    return private_key.public_key().public_bytes_raw()


def derive_shared_secret(
    private_key: X25519PrivateKey,
    peer_public_key: bytes,
) -> bytes:
    """Derive and validate an X25519 shared secret."""

    if not isinstance(private_key, X25519PrivateKey):
        raise TypeError("Expected X25519 private key")

    if not isinstance(peer_public_key, bytes):
        raise TypeError("Peer public key must be bytes")

    if len(peer_public_key) != X25519_KEY_LENGTH:
        raise ValueError("Invalid X25519 public key length")

    try:
        peer_key = X25519PublicKey.from_public_bytes(peer_public_key)

        shared_secret = private_key.exchange(peer_key)

    except ValueError as exc:
        raise ValueError("Invalid X25519 key exchange") from exc

    if len(shared_secret) != X25519_KEY_LENGTH:
        raise ValueError("Invalid shared secret length")

    if hmac.compare_digest(
        shared_secret,
        bytes(X25519_KEY_LENGTH),
    ):
        raise ValueError("All-zero shared secret rejected")

    return shared_secret


def derive_shared_secret_from_encoded_key(
    private_key: X25519PrivateKey,
    peer_public_key: str,
) -> bytes:
    """Derive a shared secret from a Base64URL public key."""

    raw_public_key = b64url_decode(
        peer_public_key,
        expected_length=X25519_KEY_LENGTH,
    )

    return derive_shared_secret(
        private_key,
        raw_public_key,
    )


EXCHANGE_KEY_LENGTH = 32
EXCHANGE_PROOF_LENGTH = 32

EXCHANGE_HKDF_INFO = b"rescuelink:enrollment-exchange:v1"


def derive_exchange_key(
    shared_secret: bytes,
    nonce: str,
) -> bytes:
    """Derive the enrollment HMAC key using HKDF-SHA256."""

    if not isinstance(shared_secret, bytes):
        raise TypeError("Shared secret must be bytes")

    if len(shared_secret) != 32:
        raise ValueError("Invalid shared secret length")

    if hmac.compare_digest(shared_secret, bytes(32)):
        raise ValueError("All-zero shared secret rejected")

    salt = b64url_decode(
        nonce,
        expected_length=32,
    )

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=EXCHANGE_KEY_LENGTH,
        salt=salt,
        info=EXCHANGE_HKDF_INFO,
    )

    return hkdf.derive(shared_secret)


def compute_exchange_proof(
    shared_secret: bytes,
    nonce: str,
    transcript: bytes,
) -> bytes:
    """Compute the HMAC-SHA256 enrollment proof."""

    if not isinstance(transcript, bytes):
        raise TypeError("Transcript must be bytes")

    if not transcript:
        raise ValueError("Transcript cannot be empty")

    exchange_key = derive_exchange_key(
        shared_secret,
        nonce,
    )

    return hmac.digest(
        exchange_key,
        transcript,
        "sha256",
    )


def verify_exchange_proof(
    private_key: X25519PrivateKey,
    peer_public_key: str,
    nonce: str,
    transcript: bytes,
    exchange_proof: str,
) -> bool:
    """Verify an encoded enrollment exchange proof."""

    try:
        received_proof = b64url_decode(
            exchange_proof,
            expected_length=EXCHANGE_PROOF_LENGTH,
        )

        shared_secret = derive_shared_secret_from_encoded_key(
            private_key,
            peer_public_key,
        )

        expected_proof = compute_exchange_proof(
            shared_secret,
            nonce,
            transcript,
        )

        return hmac.compare_digest(
            expected_proof,
            received_proof,
        )

    except (ValueError, TypeError):
        return False
