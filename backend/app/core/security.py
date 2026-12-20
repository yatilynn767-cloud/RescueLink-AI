
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerificationError,
    InvalidHashError,
)

from app.core.config import get_settings


password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(
    password: str,
    password_hash: str,
) -> bool:
    try:
        return password_hasher.verify(
            password_hash, password
        )
    except (VerificationError, InvalidHashError):
        return False


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def get_auth_secret() -> str:
    settings = get_settings()

    if settings.auth_secret_key is None:
        raise RuntimeError(
            "AUTH_SECRET_KEY is not configured"
        )

    secret = settings.auth_secret_key.get_secret_value()

    if len(secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "AUTH_SECRET_KEY must be at least 32 bytes"
        )

    return secret


def create_access_token(
    account_id: UUID,
    account_type: str,
    session_id: UUID,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(account_id),
        "account_type": account_type,
        "sid": str(session_id),
        "token_type": "access",
        "iss": settings.auth_issuer,
        "aud": settings.auth_audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(
            minutes=settings.auth_access_token_minutes
        ),
    }

    return jwt.encode(
        payload,
        get_auth_secret(),
        algorithm="HS256",
    )


def decode_access_token(token: str) -> dict:
    settings = get_settings()

    payload = jwt.decode(
        token,
        get_auth_secret(),
        algorithms=["HS256"],
        issuer=settings.auth_issuer,
        audience=settings.auth_audience,
        options={
            "require": [
                "sub",
                "sid",
                "account_type",
                "token_type",
                "iss",
                "aud",
                "iat",
                "nbf",
                "exp",
            ]
        },
    )

    if payload["token_type"] != "access":
        raise jwt.InvalidTokenError("Invalid token type")

    if payload["account_type"] not in {"admin", "member"}:
        raise jwt.InvalidTokenError("Invalid account type")

    try:
        UUID(payload["sub"])
        UUID(payload["sid"])
    except (ValueError, TypeError, AttributeError):
        raise jwt.InvalidTokenError("Invalid identity") from None

    return payload
