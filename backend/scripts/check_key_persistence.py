import argparse
import json
import time

from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from app.core.config import get_settings
from app.crypto.encoding import b64url_encode
from app.crypto.provider_factory import (
    get_key_storage_mode,
    create_signing_key_provider,
    create_ephemeral_key_provider,
)
from app.crypto.persistent_key_provider import (
    PersistentSigningKeyProvider,
    PersistentEphemeralKeyProvider,
)


STATE_PATH = Path("/tmp/rescuelink-key-restart.json")

PURPOSES = (
    "credential",
    "revocation",
    "directory",
)


def require_safe_environment():

    settings = get_settings()

    if (
        settings.app_env != "testing"
        or settings.database_name != "rescuelink_test"
        or settings.database_host != "db"
    ):
        raise RuntimeError(
            "Isolated Docker test database required"
        )

    if get_key_storage_mode() != "persistent":
        raise RuntimeError(
            "Persistent key storage required"
        )


def create_keys():

    signing = create_signing_key_provider()
    ephemeral = create_ephemeral_key_provider()

    assert isinstance(
        signing, PersistentSigningKeyProvider
    )

    assert isinstance(
        ephemeral, PersistentEphemeralKeyProvider
    )

    state = {"signing": []}

    for purpose in PURPOSES:

        kid = f"test-restart-{purpose}-{uuid4().hex}"

        reference, public_key = signing.generate(
            kid=kid,
            purpose=purpose,
        )

        state["signing"].append({
            "reference": reference,
            "kid": kid,
            "purpose": purpose,
            "public_key": b64url_encode(public_key),
        })

    private_key = X25519PrivateKey.generate()

    reference = ephemeral.store(
        private_key,
        time.time_ns() // 1000000 + 600000,
    )

    state["ephemeral"] = {
        "reference": reference,
        "public_key": b64url_encode(
            private_key.public_key().public_bytes_raw()
        ),
    }

    STATE_PATH.write_text(
        json.dumps(state),
        encoding="utf-8",
    )

    print("PROCESS A: KEYS STORED")


def verify_keys():

    state = json.loads(
        STATE_PATH.read_text(encoding="utf-8")
    )

    signing = create_signing_key_provider()
    ephemeral = create_ephemeral_key_provider()

    for item in state["signing"]:

        private_key = signing.get(
            item["reference"],
            expected_kid=item["kid"],
            expected_purpose=item["purpose"],
        )

        public_key = private_key.public_key()

        assert b64url_encode(
            public_key.public_bytes_raw()
        ) == item["public_key"]

        message = b"rescuelink-process-restart-test"

        signature = private_key.sign(message)

        public_key.verify(signature, message)

        print(
            "PASS: recovered signing key:",
            item["purpose"],
        )

    item = state["ephemeral"]

    private_key = ephemeral.get(
        item["reference"]
    )

    assert b64url_encode(
        private_key.public_key().public_bytes_raw()
    ) == item["public_key"]

    peer = X25519PrivateKey.generate()

    assert private_key.exchange(
        peer.public_key()
    ) == peer.exchange(
        private_key.public_key()
    )

    print("PASS: recovered ephemeral key")
    print("PROCESS B: ALL KEYS RECOVERED")


def cleanup():

    state = json.loads(
        STATE_PATH.read_text(encoding="utf-8")
    )

    signing = create_signing_key_provider()
    ephemeral = create_ephemeral_key_provider()

    for item in state["signing"]:
        signing.delete(item["reference"])

    ephemeral.delete(
        state["ephemeral"]["reference"]
    )

    STATE_PATH.unlink()

    print("TEST KEY CLEANUP: PASSED")


def main():

    require_safe_environment()

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["create", "verify", "cleanup"],
    )

    args = parser.parse_args()

    if args.action == "create":
        create_keys()

    elif args.action == "verify":
        verify_keys()

    else:
        cleanup()


if __name__ == "__main__":
    main()
