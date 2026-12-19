import json

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
    b64url_decode,
)

from backend.app.crypto.jws import (
    CREDENTIAL_TYPE,
    TRUST_TYPE,
    JWSValidationError,
    sign_compact_jws,
    verify_compact_jws,
)


@pytest.fixture
def jws_data():
    private_key = Ed25519PrivateKey.generate()

    payload = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "organization_name": "Test Rescue Team",
    }

    kid = "test-issuer-001"

    token = sign_compact_jws(
        payload,
        private_key,
        kid=kid,
        token_type=CREDENTIAL_TYPE,
    )

    return {
        "private_key": private_key,
        "payload": payload,
        "kid": kid,
        "token": token,
        "trusted_keys": {kid: private_key.public_key()},
    }


def verify(data, token=None, **kwargs):
    return verify_compact_jws(
        data["token"] if token is None else token,
        kwargs.get(
            "trusted_keys",
            data["trusted_keys"],
        ),
        expected_type=kwargs.get(
            "expected_type",
            CREDENTIAL_TYPE,
        ),
    )


def make_raw_token(data, header, payload):
    """Create signed test tokens with custom JSON."""

    encoded_header = b64url_encode(header)
    encoded_payload = b64url_encode(payload)

    signing_input = (f"{encoded_header}.{encoded_payload}").encode("ascii")

    signature = data["private_key"].sign(signing_input)

    return f"{encoded_header}." f"{encoded_payload}." f"{b64url_encode(signature)}"


def test_valid_jws(jws_data):
    assert verify(jws_data) == jws_data["payload"]


def test_three_segments(jws_data):
    assert len(jws_data["token"].split(".")) == 3


def test_no_padding(jws_data):
    assert "=" not in jws_data["token"]


def test_signature_length(jws_data):
    signature = jws_data["token"].split(".")[2]

    assert len(b64url_decode(signature)) == 64


def test_header_values(jws_data):
    header = json.loads(b64url_decode(jws_data["token"].split(".")[0]))

    assert header["alg"] == "Ed25519"
    assert header["kid"] == jws_data["kid"]
    assert header["typ"] == CREDENTIAL_TYPE


def test_modified_payload(jws_data):
    header, _, signature = jws_data["token"].split(".")

    payload = b64url_encode(b'{"organization_name":"Fake Team"}')

    token = f"{header}.{payload}.{signature}"

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_modified_signature(jws_data):
    header, payload, signature = jws_data["token"].split(".")

    raw = b64url_decode(signature)
    modified = bytes([raw[0] ^ 1]) + raw[1:]

    token = f"{header}.{payload}." f"{b64url_encode(modified)}"

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_unknown_issuer(jws_data):
    with pytest.raises(JWSValidationError):
        verify(jws_data, trusted_keys={})


def test_wrong_public_key(jws_data):
    wrong_key = Ed25519PrivateKey.generate()

    with pytest.raises(JWSValidationError):
        verify(
            jws_data,
            trusted_keys={jws_data["kid"]: wrong_key.public_key()},
        )


def test_wrong_token_type(jws_data):
    with pytest.raises(JWSValidationError):
        verify(
            jws_data,
            expected_type=TRUST_TYPE,
        )


@pytest.mark.parametrize(
    "algorithm",
    ["none", "EdDSA", "HS256", "RS256"],
)
def test_unsupported_algorithm(jws_data, algorithm):
    header = json.dumps(
        {
            "alg": algorithm,
            "kid": jws_data["kid"],
            "typ": CREDENTIAL_TYPE,
        }
    ).encode("utf-8")

    token = make_raw_token(
        jws_data,
        header,
        b'{"schema_version":1}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_duplicate_header_key(jws_data):
    header = (
        '{"alg":"Ed25519","alg":"none",'
        f'"kid":"{jws_data["kid"]}",'
        f'"typ":"{CREDENTIAL_TYPE}"'
        "}"
    ).encode("utf-8")

    token = make_raw_token(
        jws_data,
        header,
        b'{"schema_version":1}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_duplicate_payload_key(jws_data):
    header = b64url_decode(jws_data["token"].split(".")[0])

    token = make_raw_token(
        jws_data,
        header,
        b'{"schema_version":1,"schema_version":2}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_nested_duplicate_key(jws_data):
    header = b64url_decode(jws_data["token"].split(".")[0])

    token = make_raw_token(
        jws_data,
        header,
        b'{"keys":{"s":"one","s":"two"}}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_unsupported_critical_header(jws_data):
    header = json.dumps(
        {
            "alg": "Ed25519",
            "kid": jws_data["kid"],
            "typ": CREDENTIAL_TYPE,
            "crit": ["custom"],
            "custom": True,
        }
    ).encode("utf-8")

    token = make_raw_token(
        jws_data,
        header,
        b'{"schema_version":1}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


@pytest.mark.parametrize(
    "token",
    ["", "abc", "a.b", "a.b.c.d", ".."],
)
def test_invalid_token_structure(jws_data, token):
    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_padded_token(jws_data):
    with pytest.raises(JWSValidationError):
        verify(jws_data, jws_data["token"] + "=")


def test_non_object_payload(jws_data):
    header = b64url_decode(jws_data["token"].split(".")[0])

    token = make_raw_token(
        jws_data,
        header,
        b"[1,2,3]",
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_invalid_json_constant(jws_data):
    header = b64url_decode(jws_data["token"].split(".")[0])

    token = make_raw_token(
        jws_data,
        header,
        b'{"value":NaN}',
    )

    with pytest.raises(JWSValidationError):
        verify(jws_data, token)


def test_original_json_format(jws_data):
    header = b64url_decode(jws_data["token"].split(".")[0])

    token = make_raw_token(
        jws_data,
        header,
        b'{ "schema_version" : 1 }',
    )

    assert verify(jws_data, token) == {"schema_version": 1}


def test_unicode_payload(jws_data):
    payload = {"organization_name": "မြန်မာ ကယ်ဆယ်ရေးအဖွဲ့"}

    token = sign_compact_jws(
        payload,
        jws_data["private_key"],
        kid=jws_data["kid"],
        token_type=CREDENTIAL_TYPE,
    )

    assert verify(jws_data, token) == payload
