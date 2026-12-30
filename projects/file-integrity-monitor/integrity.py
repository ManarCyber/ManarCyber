"""Compare SHA-256 file snapshots of a local directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path


def snapshot(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Root must be a directory.")
    result = {}
    def fail(error):
        raise error
    for current, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        current = Path(current)
        dirs[:] = sorted(d for d in dirs if not (current / d).is_symlink())
        for name in sorted(files):
            path = current / name
            if path.is_symlink() or not path.is_file():
                continue
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            result[path.relative_to(root).as_posix()] = digest.hexdigest()
    return result


def compare(before, after):
    return {"added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "modified": sorted(k for k in before.keys() & after.keys() if before[k] != after[k])}


def validate_baseline(value):
    if not isinstance(value, dict) or any(
        not isinstance(key, str) or not isinstance(digest, str) or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
        for key, digest in value.items()
    ):
        raise ValueError("Invalid baseline.")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["init", "check"])
    parser.add_argument("root")
    parser.add_argument("baseline")
    args = parser.parse_args()
    try:
        root, baseline = Path(args.root).resolve(), Path(args.baseline).resolve()
        if baseline.is_relative_to(root):
            raise ValueError("Store the baseline outside the monitored folder.")
        current = snapshot(root)
        if args.mode == "init":
            with baseline.open("x", encoding="utf-8") as stream:
                json.dump(current, stream, indent=2, sort_keys=True)
            print(f"Baselined {len(current)} files.")
        else:
            previous = validate_baseline(json.loads(baseline.read_text(encoding="utf-8")))
            changes = compare(previous, current)
            print(json.dumps(changes, indent=2))
            return int(any(changes.values()))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
