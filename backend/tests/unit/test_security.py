
from uuid import uuid4

import jwt
import pytest

from app.core.security import (
    hash_password,
    verify_password,
    generate_refresh_token,
    hash_refresh_token,
    create_access_token,
    decode_access_token,
)


def test_password_hashing():
    password = "TestPassword123!"
    hashed = hash_password(password)

    assert hashed != password
    assert hashed.startswith("$argon2id$")
    assert verify_password(password, hashed)


def test_wrong_password():
    hashed = hash_password("CorrectPassword123!")

    assert not verify_password(
        "WrongPassword123!", hashed
    )


def test_invalid_password_hash():
    assert not verify_password(
        "password", "invalid-hash"
    )


def test_refresh_token_randomness():
    first = generate_refresh_token()
    second = generate_refresh_token()

    assert first != second


def test_refresh_token_hash():
    token = generate_refresh_token()
    hashed = hash_refresh_token(token)

    assert token != hashed
    assert len(hashed) == 64
    assert hash_refresh_token(token) == hashed


def test_access_token():
    account_id = uuid4()
    session_id = uuid4()

    token = create_access_token(
        account_id, "admin", session_id
    )

    payload = decode_access_token(token)

    assert payload["sub"] == str(account_id)
    assert payload["sid"] == str(session_id)
    assert payload["account_type"] == "admin"
    assert payload["token_type"] == "access"


def test_invalid_access_token():
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token("invalid.token.value")


def test_tampered_access_token():
    token = create_access_token(
        uuid4(), "member", uuid4()
    )

    header, payload, signature = token.split(".")

    replacement = "A" if signature[0] != "A" else "B"

    tampered = ".".join([
        header,
        payload,
        replacement + signature[1:],
    ])

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(tampered)
