"""Compact JWS signing and verification for RescueLink."""

import json

from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import b64url_encode, b64url_decode

JWS_ALGORITHM = "Ed25519"
JWS_SIGNATURE_LENGTH = 64

CREDENTIAL_TYPE = "rescuelink-rescue-credential+jws"
TRUST_TYPE = "rescuelink-trust+jws"
REVOCATION_TYPE = "rescuelink-revocations+jws"
DIRECTORY_TYPE = "rescuelink-team-directory+jws"


class JWSValidationError(ValueError):
    """Raised when a JWS token fails validation."""


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise JWSValidationError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def _reject_invalid_constant(value):
    raise JWSValidationError(f"Invalid JSON constant: {value}")


def _decode_json_object(raw: bytes) -> dict:
    """Decode a strict UTF-8 JSON object."""

    try:
        result = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_invalid_constant,
        )

    except (ValueError, RecursionError) as exc:
        raise JWSValidationError("Invalid JSON object") from exc

    if not isinstance(result, dict):
        raise JWSValidationError("Expected a JSON object")

    return result


def _encode_json_object(value: dict) -> bytes:
    """Serialize a JSON object as UTF-8."""

    if not isinstance(value, dict):
        raise TypeError("Expected a dictionary")

    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    _decode_json_object(encoded)

    return encoded


def sign_compact_jws(
    payload: dict,
    private_key: Ed25519PrivateKey,
    *,
    kid: str,
    token_type: str,
) -> str:
    """Create an Ed25519 Compact JWS token."""

    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")

    if not isinstance(kid, str) or not kid:
        raise ValueError("Invalid key ID")

    if not isinstance(token_type, str) or not token_type:
        raise ValueError("Invalid token type")

    header = {
        "alg": JWS_ALGORITHM,
        "kid": kid,
        "typ": token_type,
    }

    encoded_header = b64url_encode(_encode_json_object(header))

    encoded_payload = b64url_encode(_encode_json_object(payload))

    signing_input = (f"{encoded_header}.{encoded_payload}").encode("ascii")

    signature = private_key.sign(signing_input)

    encoded_signature = b64url_encode(signature)

    return f"{encoded_header}." f"{encoded_payload}." f"{encoded_signature}"


def verify_compact_jws(
    token: str,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    expected_type: str,
) -> dict:
    """Verify a Compact JWS and return its payload."""

    if not isinstance(token, str):
        raise JWSValidationError("Token must be a string")

    if not isinstance(expected_type, str) or not expected_type:
        raise JWSValidationError("Invalid expected type")

    segments = token.split(".")

    if len(segments) != 3:
        raise JWSValidationError("JWS must contain exactly three segments")

    if not all(segments):
        raise JWSValidationError("Empty JWS segment")

    encoded_header, encoded_payload, encoded_signature = segments

    try:
        raw_header = b64url_decode(encoded_header)
        raw_payload = b64url_decode(encoded_payload)

        signature = b64url_decode(
            encoded_signature,
            expected_length=JWS_SIGNATURE_LENGTH,
        )

    except (ValueError, TypeError) as exc:
        raise JWSValidationError("Invalid JWS encoding") from exc

    header = _decode_json_object(raw_header)

    if set(header) != {"alg", "kid", "typ"}:
        raise JWSValidationError("Unsupported protected header")

    if header["alg"] != JWS_ALGORITHM:
        raise JWSValidationError("Unsupported signing algorithm")

    if header["typ"] != expected_type:
        raise JWSValidationError("Unexpected token type")

    kid = header["kid"]

    if not isinstance(kid, str) or not kid:
        raise JWSValidationError("Invalid key ID")

    public_key = trusted_keys.get(kid)

    if not isinstance(public_key, Ed25519PublicKey):
        raise JWSValidationError("Unknown or invalid issuer key")

    signing_input = (f"{encoded_header}.{encoded_payload}").encode("ascii")

    try:
        public_key.verify(
            signature,
            signing_input,
        )

    except InvalidSignature as exc:
        raise JWSValidationError("Invalid JWS signature") from exc

    return _decode_json_object(raw_payload)
