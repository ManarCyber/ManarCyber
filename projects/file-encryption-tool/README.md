# File Encryption & Decryption Tool

A local Python CLI that protects small files using authenticated encryption. This guided, AI-assisted learning project demonstrates practical cryptography without implementing cryptographic primitives from scratch.

## Features

- AES-256-GCM with a fresh 96-bit nonce for each encryption.
- Password-based key derivation using scrypt with a fresh 16-byte salt.
- Authentication of ciphertext and file header; wrong passwords or tampering are rejected.
- Hidden passphrase input; confirmation before encrypting.
- Original files stay untouched; existing output files are never overwritten.

## Quick start

Python 3.12 was used during development. Install the free, open-source dependency into a local virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt

Use a disposable sample file first.

    python file_crypto.py encrypt sample.txt sample.enc
    python file_crypto.py decrypt sample.enc restored.txt

The interactive prompt expects a passphrase. Use a unique, high-entropy passphrase and keep a backup of the original file.

## Design

The format is `MCF1 | salt (16 bytes) | nonce (12 bytes) | ciphertext + authentication tag`. The header is included as additional authenticated data. The scrypt parameters are fixed in this educational format (N=32768, r=8, p=1). The derived 32-byte key is used by AES-GCM.

## Tests

    python -m unittest -v

10 tests passed, covering binary and empty file round trips, randomization, malformed data, incorrect passwords, header/ciphertext tampering, and no-overwrite behavior.

## Limitations

The tool loads files into memory and limits plaintext to 32 MiB. It does not hide file size, securely erase originals, manage keys, or guarantee recovery from interrupted writes. It has not undergone an independent security audit; use a maintained, audited encryption product for critical data. No network service is used.

## Skills demonstrated

Authenticated encryption, key derivation, binary file handling, defensive input validation, and unit testing.
