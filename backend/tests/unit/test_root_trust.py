import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
    RootTrustError,
)

from backend.app.crypto.jws import (
    TRUST_TYPE,
    CREDENTIAL_TYPE,
    JWSValidationError,
    sign_compact_jws,
)


@pytest.fixture
def root_context():

    private_key = Ed25519PrivateKey.generate()

    root = TrustedRoot(
        kid="test-root-01",
        public_key=(private_key.public_key().public_bytes_raw()),
    )

    return root, private_key


def test_valid_root(root_context):

    root, _ = root_context

    assert root.kid == "test-root-01"

    assert len(root.public_key) == 32


@pytest.mark.parametrize(
    "length",
    [0, 16, 31, 33, 64],
)
def test_invalid_public_key_length(length):

    with pytest.raises(RootTrustError):

        TrustedRoot(
            kid="test-root",
            public_key=b"\x01" * length,
        )


@pytest.mark.parametrize(
    "kid",
    ["", " ", "invalid kid", "root\nkey"],
)
def test_invalid_root_kid(kid):

    with pytest.raises(RootTrustError):

        TrustedRoot(
            kid=kid,
            public_key=b"\x01" * 32,
        )


def test_public_record_roundtrip(
    root_context,
):

    root, _ = root_context

    record = root.to_public_record()

    restored = TrustedRoot.from_encoded_key(**record)

    assert restored == root


def test_valid_root_signature(
    root_context,
):

    root, private_key = root_context

    payload = {
        "schema_version": 1,
        "version": 1,
    }

    token = sign_compact_jws(
        payload,
        private_key,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    claims = root.verify_trust_bundle_signature(token)

    assert claims == payload


def test_wrong_root_signature(
    root_context,
):

    root, _ = root_context

    wrong_key = Ed25519PrivateKey.generate()

    token = sign_compact_jws(
        {"version": 1},
        wrong_key,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    with pytest.raises(JWSValidationError):

        root.verify_trust_bundle_signature(token)


def test_unknown_root_kid(
    root_context,
):

    root, private_key = root_context

    token = sign_compact_jws(
        {"version": 1},
        private_key,
        kid="unknown-root",
        token_type=TRUST_TYPE,
    )

    with pytest.raises(JWSValidationError):

        root.verify_trust_bundle_signature(token)


def test_wrong_token_type(
    root_context,
):

    root, private_key = root_context

    token = sign_compact_jws(
        {"version": 1},
        private_key,
        kid=root.kid,
        token_type=CREDENTIAL_TYPE,
    )

    with pytest.raises(JWSValidationError):

        root.verify_trust_bundle_signature(token)
