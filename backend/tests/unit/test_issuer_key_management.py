from unittest.mock import MagicMock

import pytest

from backend.app.crypto.signing_key_provider import (
    InMemorySigningKeyProvider,
    SigningKeyUnavailableError,
)
from backend.app.services.issuer_key_management import (
    IssuerKeyManagementService,
    IssuerKeyManagementError,
)


@pytest.fixture
def service():

    db = MagicMock()

    provider = InMemorySigningKeyProvider()

    result = IssuerKeyManagementService(
        db,
        provider,
    )

    result.repository = MagicMock()

    result.repository.get_issuer_key.return_value = None

    return result


@pytest.mark.parametrize(
    "purpose",
    ["credential", "revocation", "directory"],
)
def test_generate_key(service, purpose):

    key = service.generate_development_key(
        purpose=purpose,
        development_mode=True,
    )

    assert key.purpose == purpose
    assert key.key_status == "active"
    assert len(key.public_key) == 32
    assert key.kid.startswith("test-")
    assert key.expires_at > key.not_before

    private_key = service.key_provider.get(
        key.private_key_reference,
        expected_kid=key.kid,
        expected_purpose=purpose,
    )

    assert private_key.public_key().public_bytes_raw() == key.public_key

    service.db.commit.assert_called_once()


def test_generation_disabled(service):

    with pytest.raises(IssuerKeyManagementError):

        service.generate_development_key(purpose="credential")


def test_invalid_purpose(service):

    with pytest.raises(IssuerKeyManagementError):

        service.generate_development_key(
            purpose="root",
            development_mode=True,
        )


def test_invalid_kid(service):

    with pytest.raises(IssuerKeyManagementError):

        service.generate_development_key(
            purpose="credential",
            kid="production-key",
            development_mode=True,
        )


def test_duplicate_key(service):

    service.repository.get_issuer_key.return_value = MagicMock()

    with pytest.raises(IssuerKeyManagementError):

        service.generate_development_key(
            purpose="credential",
            development_mode=True,
        )


def test_purpose_mismatch(service):

    key = service.generate_development_key(
        purpose="credential",
        development_mode=True,
    )

    with pytest.raises(SigningKeyUnavailableError):

        service.key_provider.get(
            key.private_key_reference,
            expected_kid=key.kid,
            expected_purpose="directory",
        )


def test_retire_key(service):

    key = service.generate_development_key(
        purpose="credential",
        development_mode=True,
    )

    service.repository.get_issuer_key.return_value = key

    service.retire_development_key(
        kid=key.kid,
        development_mode=True,
    )

    assert key.key_status == "retired"
    assert key.retired_at is not None
    assert len(key.public_key) == 32

    with pytest.raises(SigningKeyUnavailableError):

        service.key_provider.get(
            key.private_key_reference,
            expected_kid=key.kid,
            expected_purpose=key.purpose,
        )


def test_failed_commit_removes_key(service):

    service.db.commit.side_effect = RuntimeError("Database failure")

    with pytest.raises(RuntimeError):

        service.generate_development_key(
            purpose="credential",
            development_mode=True,
        )

    key = service.repository.add_issuer_key.call_args.args[0]

    service.db.rollback.assert_called_once()

    with pytest.raises(SigningKeyUnavailableError):

        service.key_provider.get(
            key.private_key_reference,
            expected_kid=key.kid,
            expected_purpose=key.purpose,
        )
