import tempfile
import unittest
from pathlib import Path
from file_crypto import encrypt, decrypt, transform_file

PASSWORD = "fictional violet copper meadow"


class CryptoTests(unittest.TestCase):
    def test_round_trip_binary(self):
        data = bytes(range(256))
        self.assertEqual(decrypt(encrypt(data, PASSWORD), PASSWORD), data)

    def test_empty_file(self):
        self.assertEqual(decrypt(encrypt(b"", PASSWORD), PASSWORD), b"")

    def test_randomness(self):
        self.assertNotEqual(encrypt(b"x", PASSWORD), encrypt(b"x", PASSWORD))

    def test_wrong_password(self):
        with self.assertRaises(ValueError):
            decrypt(encrypt(b"x", PASSWORD), "wrong")

    def test_tampered_ciphertext(self):
        blob = bytearray(encrypt(b"secret", PASSWORD))
        blob[-1] ^= 1
        with self.assertRaises(ValueError):
            decrypt(bytes(blob), PASSWORD)

    def test_tampered_header(self):
        blob = bytearray(encrypt(b"secret", PASSWORD))
        blob[5] ^= 1
        with self.assertRaises(ValueError):
            decrypt(bytes(blob), PASSWORD)

    def test_truncated(self):
        with self.assertRaises(ValueError):
            decrypt(b"MCF1", PASSWORD)

    def test_empty_password(self):
        with self.assertRaises(ValueError):
            encrypt(b"x", "")

    def test_files_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            encrypted = Path(directory) / "encrypted"
            restored = Path(directory) / "restored"
            source.write_bytes(b"hello")
            transform_file(source, encrypted, PASSWORD, "encrypt")
            transform_file(encrypted, restored, PASSWORD, "decrypt")
            self.assertEqual(restored.read_bytes(), b"hello")
            with self.assertRaises(FileExistsError):
                transform_file(source, restored, PASSWORD, "encrypt")
            self.assertEqual(restored.read_bytes(), b"hello")

    def test_wrong_password_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "encrypted"
            output = Path(directory) / "out"
            source.write_bytes(encrypt(b"x", PASSWORD))
            with self.assertRaises(ValueError):
                transform_file(source, output, "wrong", "decrypt")
            self.assertFalse(output.exists())
