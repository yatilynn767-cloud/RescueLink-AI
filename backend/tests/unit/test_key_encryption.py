import os

from dataclasses import replace

import pytest

from app.crypto.encoding import b64url_encode

from app.crypto.key_encryption import (
    KeyEncryptionError,
    KeyEncryptionService,
    build_key_aad,
    load_master_key,
    MASTER_KEY_ENV,
)


@pytest.fixture
def context():
    master_key = os.urandom(32)
    private_key = os.urandom(32)

    aad = build_key_aad(
        reference="signing:test-reference",
        key_type="signing",
        kid="test-credential-key",
        purpose="credential",
    )

    return KeyEncryptionService(master_key), private_key, aad


def test_encryption_round_trip(context):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    assert service.decrypt(
        material, aad=aad
    ) == private_key


def test_encrypted_material_lengths(context):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    assert len(material.nonce) == 12
    assert len(material.ciphertext) == 48
    assert material.encryption_version == 1


def test_random_nonce(context):
    service, private_key, aad = context

    first = service.encrypt(private_key, aad=aad)
    second = service.encrypt(private_key, aad=aad)

    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext


def test_wrong_master_key(context):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    wrong_service = KeyEncryptionService(os.urandom(32))

    with pytest.raises(KeyEncryptionError):
        wrong_service.decrypt(material, aad=aad)


@pytest.mark.parametrize("field_name", ["nonce", "ciphertext"])
def test_tampered_material(context, field_name):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    original = getattr(material, field_name)
    changed = bytes([original[0] ^ 1]) + original[1:]

    tampered = replace(
        material,
        **{field_name: changed},
    )

    with pytest.raises(KeyEncryptionError):
        service.decrypt(tampered, aad=aad)


@pytest.mark.parametrize(
    "changed_metadata",
    [
        {"reference": "signing:other"},
        {"kid": "different-kid"},
        {"purpose": "directory"},
        {"key_type": "ephemeral"},
        {"expires_at_ms": 123456789},
    ],
)
def test_tampered_metadata(context, changed_metadata):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    metadata = {
        "reference": "signing:test-reference",
        "key_type": "signing",
        "kid": "test-credential-key",
        "purpose": "credential",
    }

    metadata.update(changed_metadata)

    with pytest.raises(KeyEncryptionError):
        service.decrypt(
            material,
            aad=build_key_aad(**metadata),
        )


def test_unsupported_version(context):
    service, private_key, aad = context
    material = service.encrypt(private_key, aad=aad)

    changed = replace(material, encryption_version=2)

    with pytest.raises(KeyEncryptionError):
        service.decrypt(changed, aad=aad)


@pytest.mark.parametrize("length", [0, 16, 31, 33])
def test_invalid_master_key(length):
    with pytest.raises(KeyEncryptionError):
        KeyEncryptionService(os.urandom(length))


@pytest.mark.parametrize("length", [0, 16, 31, 33])
def test_invalid_private_key(context, length):
    service, _, aad = context

    with pytest.raises(KeyEncryptionError):
        service.encrypt(os.urandom(length), aad=aad)


def test_missing_master_key():
    with pytest.raises(KeyEncryptionError):
        load_master_key({})


def test_invalid_encoded_master_key():
    with pytest.raises(KeyEncryptionError):
        load_master_key({MASTER_KEY_ENV: "invalid!"})


def test_load_master_key():
    key = os.urandom(32)

    assert load_master_key({
        MASTER_KEY_ENV: b64url_encode(key)
    }) == key


def test_new_service_can_decrypt():
    master_key = os.urandom(32)
    private_key = os.urandom(32)

    aad = build_key_aad(
        reference="ephemeral:test-reference",
        key_type="ephemeral",
        expires_at_ms=1900000000000,
    )

    first = KeyEncryptionService(master_key)
    material = first.encrypt(private_key, aad=aad)

    second = KeyEncryptionService(master_key)

    assert second.decrypt(
        material, aad=aad
    ) == private_key
