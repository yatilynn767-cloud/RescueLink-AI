import os

from uuid import uuid4

import pytest

from sqlalchemy import select, func, event

from app.db.session import SessionLocal

from app.models.credentials import IssuerKey
from app.models.encrypted_keys import EncryptedPrivateKey

from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
)

from app.crypto.signing_key_provider import (
    SigningKeyUnavailableError,
)

from app.services.issuer_key_management import (
    IssuerKeyManagementService,
)


class InjectedCommitFailure(RuntimeError):
    pass


@pytest.fixture
def issuer_context():
    provider = PersistentSigningKeyProvider(
        SessionLocal,
        os.urandom(32),
    )

    kid = f"test-business-{uuid4().hex}"

    try:
        yield provider, kid

    finally:
        with SessionLocal.begin() as db:
            issuer = db.get(IssuerKey, kid)

            if issuer is not None:
                db.delete(issuer)

            rows = db.scalars(
                select(EncryptedPrivateKey).where(
                    EncryptedPrivateKey.kid == kid
                )
            ).all()

            for row in rows:
                db.delete(row)


def fail_outer_commit(session):
    if not session.in_nested_transaction():
        session.flush()

        raise InjectedCommitFailure(
            "Injected failure before outer commit"
        )


def count_private_keys(kid):
    with SessionLocal() as db:
        return db.scalar(
            select(func.count())
            .select_from(EncryptedPrivateKey)
            .where(
                EncryptedPrivateKey.kid == kid
            )
        )


def generate_key(provider, kid):
    with SessionLocal() as db:
        service = IssuerKeyManagementService(
            db,
            provider,
        )

        return service.generate_development_key(
            purpose="credential",
            development_mode=True,
            kid=kid,
        )


def test_issuer_generation_failure_rolls_back_both(
    issuer_context,
):
    provider, kid = issuer_context

    with SessionLocal() as db:
        service = IssuerKeyManagementService(
            db,
            provider,
        )

        event.listen(
            db,
            "before_commit",
            fail_outer_commit,
        )

        with pytest.raises(InjectedCommitFailure):
            service.generate_development_key(
                purpose="credential",
                development_mode=True,
                kid=kid,
            )

        assert not db.in_transaction()

    with SessionLocal() as db:
        assert db.get(IssuerKey, kid) is None

    assert count_private_keys(kid) == 0


def test_issuer_generation_commits_both(
    issuer_context,
):
    provider, kid = issuer_context

    generate_key(provider, kid)

    with SessionLocal() as db:
        issuer = db.get(IssuerKey, kid)

        assert issuer is not None
        assert issuer.key_status == "active"

        reference = issuer.private_key_reference
        public_key = issuer.public_key

        assert db.get(
            EncryptedPrivateKey,
            reference,
        ) is not None

    assert count_private_keys(kid) == 1

    recovered = provider.get(
        reference,
        expected_kid=kid,
        expected_purpose="credential",
    )

    assert (
        recovered.public_key().public_bytes_raw()
        == public_key
    )


def test_issuer_retirement_failure_preserves_both(
    issuer_context,
):
    provider, kid = issuer_context

    issuer = generate_key(provider, kid)

    reference = issuer.private_key_reference
    original_public_key = issuer.public_key

    with SessionLocal() as db:
        service = IssuerKeyManagementService(
            db,
            provider,
        )

        event.listen(
            db,
            "before_commit",
            fail_outer_commit,
        )

        with pytest.raises(InjectedCommitFailure):
            service.retire_development_key(
                kid=kid,
                development_mode=True,
            )

        assert not db.in_transaction()

    with SessionLocal() as db:
        issuer = db.get(IssuerKey, kid)

        assert issuer is not None
        assert issuer.key_status == "active"
        assert issuer.retired_at is None

        assert db.get(
            EncryptedPrivateKey,
            reference,
        ) is not None

    recovered = provider.get(
        reference,
        expected_kid=kid,
        expected_purpose="credential",
    )

    assert (
        recovered.public_key().public_bytes_raw()
        == original_public_key
    )


def test_issuer_retirement_commits_both(
    issuer_context,
):
    provider, kid = issuer_context

    issuer = generate_key(provider, kid)

    reference = issuer.private_key_reference

    with SessionLocal() as db:
        service = IssuerKeyManagementService(
            db,
            provider,
        )

        service.retire_development_key(
            kid=kid,
            development_mode=True,
        )

    with SessionLocal() as db:
        issuer = db.get(IssuerKey, kid)

        assert issuer is not None
        assert issuer.key_status == "retired"
        assert issuer.retired_at is not None

        assert db.get(
            EncryptedPrivateKey,
            reference,
        ) is None

    assert count_private_keys(kid) == 0

    with pytest.raises(SigningKeyUnavailableError):
        provider.get(
            reference,
            expected_kid=kid,
            expected_purpose="credential",
        )


def test_failed_generation_can_retry(
    issuer_context,
):
    provider, kid = issuer_context

    with SessionLocal() as db:
        service = IssuerKeyManagementService(
            db,
            provider,
        )

        event.listen(
            db,
            "before_commit",
            fail_outer_commit,
        )

        with pytest.raises(InjectedCommitFailure):
            service.generate_development_key(
                purpose="credential",
                development_mode=True,
                kid=kid,
            )

    assert count_private_keys(kid) == 0

    generate_key(provider, kid)

    assert count_private_keys(kid) == 1

    with SessionLocal() as db:
        issuer = db.get(IssuerKey, kid)

        assert issuer is not None
        assert issuer.key_status == "active"
