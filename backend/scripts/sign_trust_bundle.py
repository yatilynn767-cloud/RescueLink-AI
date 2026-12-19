import argparse
import json

from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)

from backend.app.crypto.jws import (
    TRUST_TYPE,
    sign_compact_jws,
)

from backend.app.crypto.trust_bundle import (
    TRUST_ISSUER,
    TRUST_SCHEMA_VERSION,
    MAX_TRUST_LIFETIME_MS,
    current_time_ms,
    validate_trust_bundle_claims,
    verify_trust_bundle,
)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--keys",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--version",
        required=True,
        type=int,
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path,
    )

    args = parser.parse_args()

    root_dir = Path.home() / "RescueLink-Offline-Test-Root"

    public_record = json.loads(
        (root_dir / "test_root_public.json").read_text(encoding="utf-8")
    )

    root = TrustedRoot.from_encoded_key(**public_record)

    if not root.kid.startswith("test-root-"):

        raise SystemExit("Only development roots are supported")

    if args.output.exists():

        raise SystemExit("Output already exists")

    keys = json.loads(args.keys.read_text(encoding="utf-8"))

    now = current_time_ms()

    claims = {
        "schema_version": TRUST_SCHEMA_VERSION,
        "issuer": TRUST_ISSUER,
        "version": args.version,
        "issued_at_ms": now,
        "expires_at_ms": (now + MAX_TRUST_LIFETIME_MS),
        "keys": keys,
    }

    validate_trust_bundle_claims(
        claims,
        now_ms=now,
    )

    if any(not key["kid"].startswith("test-") for key in keys):
        raise SystemExit("Only development keys are supported")

    password = getpass("Enter test root password: ")

    private_key = load_pem_private_key(
        (root_dir / "test_root_private.pem").read_bytes(),
        password=password.encode("utf-8"),
    )

    if not isinstance(
        private_key,
        Ed25519PrivateKey,
    ):
        raise SystemExit("Invalid root private key type")

    if private_key.public_key().public_bytes_raw() != root.public_key:
        raise SystemExit("Root public/private key mismatch")

    token = sign_compact_jws(
        claims,
        private_key,
        kid=root.kid,
        token_type=TRUST_TYPE,
    )

    verify_trust_bundle(
        token,
        trusted_root=root,
        now_ms=now,
    )

    with args.output.open(
        "x",
        encoding="ascii",
    ) as file:

        file.write(token)

    print("TRUST BUNDLE SIGNED")
    print(f"Version: {args.version}")
    print(f"Output: {args.output}")
    print("DEVELOPMENT USE ONLY")


if __name__ == "__main__":

    main()
