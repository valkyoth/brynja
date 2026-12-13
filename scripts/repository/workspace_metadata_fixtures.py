"""Shared workspace fixtures and validator subprocess helpers."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile

VALIDATOR = Path(__file__).with_name("validate-workspace-metadata.py")


def check_source_size_boundaries() -> None:
    """Run the same CLI as CI, against a small isolated workspace."""
    checker = Path(__file__).resolve().with_name("check-source-size.py")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        paths = ("crates/demo/src/lib.rs", "scripts/nested/run script.py", "scripts/test.sh")
        for path in paths:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(b"line\n" * 500)
        (root / "scripts/guide.md").write_bytes(b"\n" * 501)
        (root / "outside.rs").write_bytes(b"\n" * 501)
        cmd = [sys.executable, str(checker)]
        subprocess.run(cmd, cwd=root, check=True, capture_output=True)

        # Cover an unterminated last line, CRLF and a file of entirely blank lines.
        for path, data in zip(paths, (b"\n" * 500 + b"x", b"x\r\n" * 501, b"\n" * 501), strict=True):
            (root / path).write_bytes(data)
        result = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
        expected = ["code files exceed 500 lines:", *(f"{path}: 501" for path in paths)]
        if result.returncode != 1 or result.stderr.splitlines() != expected:
            raise AssertionError(f"workspace size diagnostics differ: {result}")


def package(document: dict, name: str) -> dict:
    return next(item for item in document["packages"] if item["name"] == name)


def package_id(document: dict, name: str) -> str:
    return package(document, name)["id"]


def node(document: dict, name: str) -> dict:
    identifier = package_id(document, name)
    return next(item for item in document["resolve"]["nodes"] if item["id"] == identifier)


def dependency(document: dict, owner: str, name: str) -> dict:
    return next(
        item for item in package(document, owner)["dependencies"] if item["name"] == name
    )


def validator_result(
    document: dict,
    mode: str,
) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as fixture:
        json.dump(document, fixture)
        fixture.flush()
        return subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "--mode",
                mode,
                fixture.name,
            ],
            check=False,
            capture_output=True,
            text=True,
        )


def require_rejection(
    document: dict,
    mode: str,
    expected: str,
    label: str,
) -> None:
    result = validator_result(document, mode)
    if result.returncode == 0:
        raise AssertionError(f"workspace validator accepted {label}")
    if expected not in result.stderr:
        raise AssertionError(
            f"{label} did not report {expected!r}: {result.stderr.strip()}"
        )


def metadata(*options: str) -> dict:
    return json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", *options],
            text=True,
        )
    )


def graph_dependency(document: dict, owner: str, dependency_name: str) -> dict:
    return {
        "name": dependency_name.replace("-", "_"),
        "pkg": package_id(document, dependency_name),
        "dep_kinds": [{"kind": None, "target": None}],
    }
