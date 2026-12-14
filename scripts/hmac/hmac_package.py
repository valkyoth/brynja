"""HMAC archive footprint policy; it does not authorize publication."""
from pathlib import Path, PurePosixPath
import tomllib

REQUIRED = frozenset({
    "Cargo.toml", "Cargo.toml.orig", "LICENSE-APACHE", "LICENSE-MIT", "README.md",
    "src/lib.rs", "src/algorithms.rs", "src/bits.rs", "src/engine.rs", "src/general.rs", "src/output.rs", "src/scratch.rs", "src/policy.rs",
    "src/execution/mod.rs", "src/execution/adapter.rs",
    "src/execution/backends.rs", "src/execution/retained.rs", "src/execution/tests.rs",
})
OPTIONAL = frozenset({"Cargo.lock", ".cargo_vcs_info.json"})


def dependency(name, feature=None):
    """Pin only the named package, using the same version as the archive producer."""
    manifest = Path(__file__).resolve().parents[2] / "crates" / name / "Cargo.toml"
    package = tomllib.loads(manifest.read_text())["package"]
    if package["name"] != name:
        raise ValueError("unexpected HMAC package identity")
    extra = f', features=["{feature}"]' if feature else ''
    return f'{name}={{version="={package["version"]}", default-features=false{extra}}}'


def validate_members(members):
    names = list(members)
    if len(names) != len(set(names)):
        raise ValueError("duplicate HMAC package entry")
    for name in names:
        path = PurePosixPath(name)
        if str(path) != name or path.is_absolute() or ".." in path.parts or "\\" in name:
            raise ValueError("noncanonical HMAC package entry")
    actual = set(names)
    if REQUIRED - actual or actual - REQUIRED - OPTIONAL:
        raise ValueError("HMAC archive must contain only reviewed Rust sources and package metadata")
