import json

from getpass import getpass
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    BestAvailableEncryption,
)

from backend.app.crypto.root_trust import (
    TrustedRoot,
)


def main():

    output_dir = Path.home() / "RescueLink-Offline-Test-Root"

    private_path = output_dir / "test_root_private.pem"

    public_path = output_dir / "test_root_public.json"

    if private_path.exists() or public_path.exists():
        raise SystemExit(
            "Root files already exist. " "Automatic replacement is forbidden."
        )

    password = getpass("Enter a strong test root password: ")

    confirmation = getpass("Confirm password: ")

    if len(password) < 16:

        raise SystemExit("Password must contain " "at least 16 characters.")

    if password != confirmation:

        raise SystemExit("Passwords do not match.")

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes_raw()

    root = TrustedRoot(
        kid=f"test-root-{uuid4().hex}",
        public_key=public_key,
    )

    encrypted_private_key = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=(BestAvailableEncryption(password.encode("utf-8"))),
    )

    with private_path.open("xb") as file:

        file.write(encrypted_private_key)

    with public_path.open(
        "x",
        encoding="utf-8",
    ) as file:

        json.dump(
            root.to_public_record(),
            file,
            indent=2,
        )

    print("TEST ROOT KEY GENERATED")
    print(f"Root KID: {root.kid}")
    print(f"Public key file: {public_path}")
    print(f"Encrypted private key: {private_path}")
    print("DEVELOPMENT USE ONLY")


if __name__ == "__main__":

    main()
