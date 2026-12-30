# File Integrity Monitor

A local Python tool that creates SHA-256 file baselines and detects changes between snapshots. Developed as a guided, AI-assisted defensive security learning project.

## Run

Python 3.12; standard library only.

    mkdir demo
    echo "baseline" > demo/example.txt
    python3 integrity.py init demo baseline.json
    echo "changed" > demo/example.txt
    python3 integrity.py check demo baseline.json

Place the baseline outside the monitored directory. The init command will not overwrite an existing baseline.

## Example

    {
      "added": [],
      "removed": [],
      "modified": ["example.txt"]
    }

Exit code 0 means no differences (or successful initialization); 1 indicates changes; 2 indicates an input or operational error.

## Design

The tool reads regular files in chunks, calculates SHA-256 digests, stores relative paths and digests in JSON, then compares the saved and new snapshots. Added, deleted and content-modified files are reported separately. Symbolic links and special files are skipped.

## Tests

    python3 -m unittest -v

7 tests passed: empty folders, nested files, known hashes, change categories, unchanged content, symlink handling, invalid baseline, and missing directories (some cases are combined).

## Limitations

This is a point-in-time scanner, not continuous monitoring. It does not detect permission-only changes or prevent modifications. Store the baseline in a trusted, access-controlled location; an attacker who can change it may evade detection. Files changing during scanning can give inconsistent results, and the implementation is not hardened against concurrent path replacement. Use a controlled lab directory, not an adversarial live filesystem.

## Skills demonstrated

SHA-256, directory traversal, JSON, change detection, and defensive testing.
