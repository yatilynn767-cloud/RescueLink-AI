from unittest.mock import patch

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from app.core.errors import APIError

from backend.app.crypto.encoding import (
    b64url_encode,
)

from backend.app.crypto.root_configuration import (
    ROOT_KID_ENV,
    ROOT_PUBLIC_KEY_ENV,
    RootConfigurationError,
    load_trusted_root,
)

from backend.app.api.v1.admin_revocations import (
    get_trusted_root,
)


@pytest.fixture
def valid_environment():

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes_raw()

    return {
        ROOT_KID_ENV: "test-root-v1",
        ROOT_PUBLIC_KEY_ENV: b64url_encode(public_key),
    }


def test_valid_configuration(valid_environment):

    root = load_trusted_root(valid_environment)

    assert root.kid == "test-root-v1"

    assert len(root.public_key) == 32


def test_missing_configuration():

    with pytest.raises(RootConfigurationError):

        load_trusted_root({})


def test_missing_kid(valid_environment):

    del valid_environment[ROOT_KID_ENV]

    with pytest.raises(RootConfigurationError):

        load_trusted_root(valid_environment)


def test_missing_public_key(valid_environment):

    del valid_environment[ROOT_PUBLIC_KEY_ENV]

    with pytest.raises(RootConfigurationError):

        load_trusted_root(valid_environment)


@pytest.mark.parametrize(
    "kid",
    [
        "",
        " ",
        "invalid kid",
        " root-v1",
        "root-v1 ",
        "a" * 129,
    ],
)
def test_invalid_kid(
    valid_environment,
    kid,
):

    valid_environment[ROOT_KID_ENV] = kid

    with pytest.raises(RootConfigurationError):

        load_trusted_root(valid_environment)


@pytest.mark.parametrize(
    "public_key",
    [
        "",
        " ",
        "invalid!",
        "AAAA=",
        "AAAA",
        b64url_encode(b"a" * 31),
        b64url_encode(b"a" * 33),
    ],
)
def test_invalid_public_key(
    valid_environment,
    public_key,
):

    valid_environment[ROOT_PUBLIC_KEY_ENV] = public_key

    with pytest.raises(RootConfigurationError):

        load_trusted_root(valid_environment)


def test_public_key_whitespace(valid_environment):

    valid_environment[ROOT_PUBLIC_KEY_ENV] += " "

    with pytest.raises(RootConfigurationError):

        load_trusted_root(valid_environment)


def test_load_from_environment(valid_environment):

    with patch.dict(
        "os.environ",
        valid_environment,
        clear=True,
    ):

        root = load_trusted_root()

    assert root.kid == "test-root-v1"


def test_empty_mapping_does_not_use_os_environment(
    valid_environment,
):

    with patch.dict(
        "os.environ",
        valid_environment,
        clear=True,
    ):

        with pytest.raises(RootConfigurationError):

            load_trusted_root({})


def test_api_dependency_valid_configuration(
    valid_environment,
):

    with patch.dict(
        "os.environ",
        valid_environment,
        clear=True,
    ):

        root = get_trusted_root()

    assert root.kid == "test-root-v1"


def test_api_dependency_missing_configuration():

    with patch.dict(
        "os.environ",
        {},
        clear=True,
    ):

        with pytest.raises(APIError) as error:

            get_trusted_root()

    assert error.value.status_code == 503


def test_api_dependency_invalid_configuration(
    valid_environment,
):

    valid_environment[ROOT_PUBLIC_KEY_ENV] = "invalid-key!"

    with patch.dict(
        "os.environ",
        valid_environment,
        clear=True,
    ):

        with pytest.raises(APIError) as error:

            get_trusted_root()

    assert error.value.status_code == 503
