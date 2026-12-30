"""Password-based authenticated file encryption, for small local files."""
import argparse
import os
import sys
import warnings
from getpass import getpass, GetPassWarning
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"MCF1"
HEADER_SIZE = 32  # magic (4), salt (16), nonce (12)
LIMIT = 32 * 1024 * 1024


def derive_key(password, salt):
    if not password:
        raise ValueError("Password must not be empty.")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(
        password.encode("utf-8")
    )


def encrypt(data, password):
    if len(data) > LIMIT:
        raise ValueError("File exceeds the 32 MiB limit.")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    return header + AESGCM(derive_key(password, salt)).encrypt(nonce, data, header)


def decrypt(blob, password):
    if not HEADER_SIZE + 16 <= len(blob) <= LIMIT + HEADER_SIZE + 16:
        raise ValueError("Invalid encrypted file size.")
    if blob[:4] != MAGIC:
        raise ValueError("Unrecognized encrypted file format.")
    header = blob[:HEADER_SIZE]
    try:
        return AESGCM(derive_key(password, header[4:20])).decrypt(
            header[20:32], blob[HEADER_SIZE:], header
        )
    except InvalidTag as exc:
        raise ValueError("Authentication failed: wrong password or modified file.") from exc


def transform_file(source, destination, password, mode):
    source, destination = Path(source), Path(destination)
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("Invalid mode.")
    with source.open("rb") as stream:
        data = stream.read(LIMIT + HEADER_SIZE + 17)
    result = encrypt(data, password) if mode == "encrypt" else decrypt(data, password)
    # Never overwrite an existing file; authenticate before creating the output.
    with destination.open("xb") as stream:
        stream.write(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("source")
    parser.add_argument("destination")
    args = parser.parse_args()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Passphrase: ")
            if args.mode == "encrypt":
                if len(password) < 15:
                    raise ValueError("Choose a passphrase of at least 15 characters.")
                if password != getpass("Confirm passphrase: "):
                    raise ValueError("Passphrases do not match.")
        transform_file(args.source, args.destination, password, args.mode)
    except (OSError, ValueError, EOFError, KeyboardInterrupt, GetPassWarning) as exc:
        print(f"Operation failed: {exc}", file=sys.stderr)
        return 1
    print(f"{args.mode.capitalize()} completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
