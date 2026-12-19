"""Strict unpadded Base64URL encoding for RescueLink."""

import base64
import binascii
import re

_BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]*")


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded Base64URL."""
    if not isinstance(data, bytes):
        raise TypeError("Expected bytes")

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(
    value: str,
    *,
    expected_length: int | None = None,
) -> bytes:
    """Decode and validate canonical unpadded Base64URL."""
    if not isinstance(value, str):
        raise TypeError("Expected a string")

    if not _BASE64URL_PATTERN.fullmatch(value):
        raise ValueError("Invalid Base64URL characters")

    if len(value) % 4 == 1:
        raise ValueError("Invalid Base64URL length")

    padding = "=" * (-len(value) % 4)

    try:
        decoded = base64.b64decode(
            value + padding,
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64URL encoding") from exc

    if b64url_encode(decoded) != value:
        raise ValueError("Non-canonical Base64URL encoding")

    if expected_length is not None:
        if len(decoded) != expected_length:
            raise ValueError(
                f"Expected {expected_length} bytes, " f"received {len(decoded)}"
            )

    return decoded
