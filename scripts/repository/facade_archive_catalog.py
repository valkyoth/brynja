"""Current facade archive closure; historical hash acceptance stays untouched."""
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def version(name):
    """Resolve the expected version from the workspace, never from the consumer under test."""
    package = tomllib.loads((ROOT / "crates" / name / "Cargo.toml").read_text())["package"]
    if package["name"] != name:
        raise ValueError("facade archive manifest identity changed")
    return package["version"]


HMAC = ("brynja-mac-hmac", version("brynja-mac-hmac"), ("src/lib.rs",))


def specifications(packaging):
    declared = packaging.PACKAGING_PACKAGES
    if HMAC[0] not in {name for name, *_ in declared}:
        declared = (*declared, HMAC)
    if len({name for name, *_ in declared}) != len(declared):
        raise ValueError("duplicate facade archive identity")
    return tuple((name, version(name), required) for name, _, required in declared)
