#!/usr/bin/env python3
"""Enforce the workspace review limit, including tests and the last unterminated line."""

import os
from pathlib import Path
import stat
import sys

LIMIT = 500


def walk_error(error: OSError) -> None:
    raise error


def sources():
    for root in ("crates", "scripts"):
        for directory, _, files in os.walk(root, onerror=walk_error):
            for name in files:
                if name.endswith((".rs", ".py", ".sh")):
                    path = Path(directory, name)
                    if stat.S_ISREG(path.lstat().st_mode):
                        yield path


def main() -> int:
    violations = []
    checked = 0
    for path in sources():
        with path.open("rb") as source:
            lines = sum(1 for _ in source)
        checked += 1
        if lines > LIMIT:
            violations.append((path, lines))
    if violations:
        print(f"code files exceed {LIMIT} lines:", file=sys.stderr)
        for path, lines in sorted(violations):
            print(f"{path}: {lines}", file=sys.stderr)
        return 1
    print(f"Workspace size: {checked} source files at or below {LIMIT} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
