import hashlib
import tempfile
import unittest
from pathlib import Path
from integrity import snapshot, compare, validate_baseline


class IntegrityTests(unittest.TestCase):
    def test_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(snapshot(folder), {})

    def test_hash_and_subfolder(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sub"
            path.mkdir()
            (path / "file").write_bytes(b"test")
            self.assertEqual(snapshot(folder), {"sub/file": hashlib.sha256(b"test").hexdigest()})

    def test_all_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a").write_text("old")
            (root / "b").write_text("remove")
            before = snapshot(root)
            (root / "a").write_text("new")
            (root / "b").unlink()
            (root / "c").write_text("added")
            self.assertEqual(compare(before, snapshot(root)), {"added": ["c"], "removed": ["b"], "modified": ["a"]})

    def test_unchanged(self):
        self.assertEqual(compare({"a": "x"}, {"a": "x"}), {"added": [], "removed": [], "modified": []})

    def test_symlink_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "target").write_text("x")
            (root / "link").symlink_to(root / "target")
            self.assertEqual(list(snapshot(root)), ["target"])

    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):
            validate_baseline({"file": "not a hash"})

    def test_missing_root(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                snapshot(Path(folder) / "missing")
