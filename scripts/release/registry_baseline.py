"""Complete Cargo's staged registry with exact, already published dependencies."""

import hashlib
import json
import os
from pathlib import Path
import tomllib

from release_policy import ROOT


def archived_index(data, name, version, checksum):
    # The pinned Cargo sparse cache stores NUL-delimited version / JSON pairs.
    # Refuse unknown cache layouts instead of substituting workspace sources.
    parts = data.split(b"\0")
    matches = [parts[i + 1] for i, part in enumerate(parts[:-1]) if part == version.encode()]
    if len(matches) != 1:
        raise ValueError(f"{name} {version}: need exactly one sparse index entry")
    entry = json.loads(matches[0])
    if (entry["name"], entry["vers"], entry["cksum"]) != (name, version, checksum) or entry["yanked"] is not False:
        raise ValueError(f"{name} {version}: wrong or withdrawn baseline entry")
    return matches[0] + b"\n"


def install_baseline(registry, plan, root=ROOT):
    fixture = root / "assurance/registry-checkpoint"
    pins = tomllib.loads((fixture / "Cargo.lock").read_text())["package"]
    expected = {name: row["version"] for name, row in plan["crates"].items()
                if not row["publish"] and row["change"] == "unchanged"}
    externals = {p["name"]: p for p in tomllib.loads((root / "Cargo.lock").read_text())["package"]
                 if "source" in p}
    expected.update({name: row["version"] for name, row in externals.items()})
    manifest = tomllib.loads((fixture / "Cargo.toml").read_text())
    declarations = {n: {"version": "=" + v, "default-features": False} for n, v in expected.items()}
    if (manifest.get("dependencies") != declarations
            or manifest["package"].get("publish") is not False
            or manifest["package"]["name"] != "brynja-registry-baseline"):
        raise ValueError("registry rehearsal fixture must pin the exact retained and external graph")
    sources = [p for p in pins if p["name"] != "brynja-registry-baseline"]
    if len(sources) != len(expected) or {p["name"]: p["version"] for p in sources} != expected:
        raise ValueError("registry rehearsal lock must cover only and all retained and external packages")
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
    sparse = "index.crates.io-1949cf8c6b5b557f"
    checksums = {}
    for package in sources:
        name, version, checksum = (package[key] for key in ("name", "version", "checksum"))
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("not a crates.io release: " + name)
        if name in externals and checksum != externals[name]["checksum"]:
            raise ValueError("external dependency differs from workspace: " + name)
        relative = Path(name[:2], name[2:4], name)
        stem = f"{name}-{version}.crate"
        try:
            data = (cache / "cache" / sparse / stem).read_bytes()
            index = (cache / "index" / sparse / ".cache" / relative).read_bytes()
        except FileNotFoundError as error:
            raise ValueError("first run cargo fetch --locked --manifest-path assurance/registry-checkpoint/Cargo.toml") from error
        if hashlib.sha256(data).hexdigest() != checksum:
            raise ValueError("registry archive checksum mismatch: " + stem)
        row = archived_index(index, name, version, checksum)
        local = registry / "index" / relative
        local.parent.mkdir(parents=True, exist_ok=True)
        with local.open("xb") as file:
            file.write(row)
        with (registry / stem).open("xb") as file:
            file.write(data)
        checksums[name] = checksum
    return expected, checksums
