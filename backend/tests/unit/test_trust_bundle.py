from copy import deepcopy

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.crypto.encoding import (
    b64url_encode,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.jws import (
    TRUST_TYPE,
    sign_compact_jws,
)

from backend.app.crypto.trust_bundle import (
    TrustBundleError,
    MAX_TRUST_LIFETIME_MS,
    current_time_ms,
    validate_trust_bundle_claims,
    verify_trust_bundle,
    validate_bundle_version,
    resolve_operational_key,
)


@pytest.fixture
def context():

    now = current_time_ms()

    private_key = Ed25519PrivateKey.generate()

    root = TrustedRoot(
        kid="test-root-01",
        public_key=(private_key.public_key().public_bytes_raw()),
    )

    keys = []

    for purpose in (
        "credential",
        "revocation",
        "directory",
    ):

        operational_key = Ed25519PrivateKey.generate()

        keys.append(
            {
                "kid": f"test-{purpose}-01",
                "purpose": purpose,
                "public_key": b64url_encode(
                    operational_key.public_key().public_bytes_raw()
                ),
                "not_before_ms": now - 1000,
                "expires_at_ms": (now + MAX_TRUST_LIFETIME_MS),
            }
        )

    claims = {
        "schema_version": 1,
        "issuer": "rescuelink-authority",
        "version": 1,
        "issued_at_ms": now,
        "expires_at_ms": (now + MAX_TRUST_LIFETIME_MS),
        "keys": keys,
    }

    return root, private_key, claims, now


def test_valid_bundle(context):

    root, private_key, claims, now = context

    token = sign_compact_jws(
        claims,
        private_key,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    assert (
        verify_trust_bundle(
            token,
            trusted_root=root,
            now_ms=now,
        )
        == claims
    )


def test_expired_bundle(context):

    _, _, claims, _ = context

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=claims["expires_at_ms"],
        )


def test_future_bundle(context):

    _, _, claims, now = context

    claims["issued_at_ms"] = now + 1000

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


def test_excessive_lifetime(context):

    _, _, claims, now = context

    claims["expires_at_ms"] += 1

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


@pytest.mark.parametrize(
    "version",
    [0, -1, True, "1", 1.5],
)
def test_invalid_version(context, version):

    _, _, claims, now = context

    claims["version"] = version

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


def test_duplicate_kid(context):

    _, _, claims, now = context

    claims["keys"].append(deepcopy(claims["keys"][0]))

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


def test_duplicate_public_key(context):

    _, _, claims, now = context

    claims["keys"][1]["public_key"] = claims["keys"][0]["public_key"]

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


def test_invalid_key_purpose(context):

    _, _, claims, now = context

    claims["keys"][0]["purpose"] = "root"

    with pytest.raises(TrustBundleError):

        validate_trust_bundle_claims(
            claims,
            now_ms=now,
        )


def test_root_cannot_be_operational(context):

    root, private_key, claims, now = context

    claims["keys"][0]["public_key"] = b64url_encode(root.public_key)

    token = sign_compact_jws(
        claims,
        private_key,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    with pytest.raises(TrustBundleError):

        verify_trust_bundle(
            token,
            trusted_root=root,
            now_ms=now,
        )


def test_version_rollback():

    with pytest.raises(TrustBundleError):

        validate_bundle_version(
            incoming_version=1,
            incoming_token="old",
            current_version=2,
            current_token="new",
        )


def test_same_version_conflict():

    with pytest.raises(TrustBundleError):

        validate_bundle_version(
            incoming_version=2,
            incoming_token="different",
            current_version=2,
            current_token="original",
        )


def test_identical_version_retry():

    assert (
        validate_bundle_version(
            incoming_version=2,
            incoming_token="same",
            current_version=2,
            current_token="same",
        )
        is False
    )


def test_newer_version():

    assert (
        validate_bundle_version(
            incoming_version=3,
            incoming_token="new",
            current_version=2,
            current_token="old",
        )
        is True
    )


def test_resolve_operational_key(context):

    _, _, claims, now = context

    public_key = resolve_operational_key(
        claims,
        kid="test-credential-01",
        purpose="credential",
        now_ms=now,
    )

    assert (
        b64url_encode(public_key.public_bytes_raw()) == claims["keys"][0]["public_key"]
    )


def test_wrong_operational_purpose(context):

    _, _, claims, now = context

    with pytest.raises(TrustBundleError):

        resolve_operational_key(
            claims,
            kid="test-credential-01",
            purpose="directory",
            now_ms=now,
        )


def test_unknown_operational_key(context):

    _, _, claims, now = context

    with pytest.raises(TrustBundleError):

        resolve_operational_key(
            claims,
            kid="unknown-key",
            purpose="credential",
            now_ms=now,
        )


def test_expired_operational_key(context):

    _, _, claims, now = context

    claims["keys"][0]["expires_at_ms"] = now

    with pytest.raises(TrustBundleError):

        resolve_operational_key(
            claims,
            kid="test-credential-01",
            purpose="credential",
            now_ms=now,
        )
