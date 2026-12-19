import pytest

from backend.app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)


def test_encode_known_value():
    assert b64url_encode(b"hello") == "aGVsbG8"


def test_decode_known_value():
    assert b64url_decode("aGVsbG8") == b"hello"


def test_urlsafe_characters():
    assert b64url_encode(b"\xfb\xff") == "-_8"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"a",
        b"hello",
        bytes(range(32)),
        bytes(range(64)),
        bytes(range(256)),
    ],
)
def test_round_trip(data):
    assert b64url_decode(b64url_encode(data)) == data


@pytest.mark.parametrize(
    "value",
    [
        "aGVsbG8=",
        "aGVsbG8==",
        "abc+",
        "abc/",
        "abc ",
        "abc\n",
        "abc\t",
        "A",
        "AB",
        "é",
    ],
)
def test_invalid_encoding(value):
    with pytest.raises(ValueError):
        b64url_decode(value)


@pytest.mark.parametrize("length", [32, 64])
def test_expected_length(length):
    data = bytes(range(length))

    assert (
        b64url_decode(
            b64url_encode(data),
            expected_length=length,
        )
        == data
    )


def test_wrong_length():
    with pytest.raises(ValueError):
        b64url_decode("aGVsbG8", expected_length=32)


def test_invalid_encode_type():
    with pytest.raises(TypeError):
        b64url_encode("hello")


def test_invalid_decode_type():
    with pytest.raises(TypeError):
        b64url_decode(b"hello")
