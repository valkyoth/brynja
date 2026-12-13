"""Review the dependency edges, features and ownership of the SHA-2 packages."""

import tomllib
from pathlib import Path

CORE_MANIFEST = Path("crates/brynja-hash-core/Cargo.toml")
MANIFEST = Path("crates/brynja-hash-sha2/Cargo.toml")
CRYPTO_MANIFEST = Path("crates/brynja-crypto/Cargo.toml")
PACKAGE_POLICY = Path("package-policy.toml")


class Sha256PolicyError(RuntimeError):
    """The reviewed portable SHA-2 boundary differs from policy."""


def fail(message: str) -> None:
    raise Sha256PolicyError(message)


def validate_packages(root: Path) -> None:
    core = tomllib.loads((root / CORE_MANIFEST).read_text(encoding="utf-8"))
    if core.get("dependencies"):
        fail("brynja-hash-core gained a dependency")
    manifest = tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if set(manifest.get("dependencies", {})) != {
        "brynja-core",
        "brynja-hash-core",
        "brynja-crypto-cpu",
    }:
        fail("brynja-hash-sha2 dependency boundary changed")
    crypto = tomllib.loads((root / CRYPTO_MANIFEST).read_text(encoding="utf-8"))
    if set(crypto.get("dependencies", {})) != {
        "brynja-core",
        "brynja-cipher-chacha",
        "brynja-aead-chacha20poly1305",
        "brynja-mac-poly1305",
        "brynja-cipher-aes",
        "brynja-universal-hash-ghash",
        "brynja-aead-gcm",
        "brynja-crypto-cpu",
        "brynja-hash-sha2",
        "brynja-hash-sha3",
        "brynja-hash-parallel",
        "brynja-hash-tuple",
        "brynja-mac-kmac",
        "brynja-mac-hmac",
    }:
        fail("brynja-crypto SHA-256 ownership changed")
    if crypto["dependencies"]["brynja-aead-gcm"] != {"workspace": True, "optional": True}:
        fail("brynja-crypto AEAD dependency must remain optional and workspace-owned")
    if crypto["dependencies"]["brynja-aead-chacha20poly1305"] != {"workspace": True, "optional": True}:
        fail("brynja-crypto ChaCha20-Poly1305 dependency must remain optional and workspace-owned")
    if crypto["dependencies"]["brynja-mac-poly1305"] != {"workspace": True, "optional": True}:
        fail("brynja-crypto Poly1305 dependency must remain optional and workspace-owned")
    if crypto["dependencies"]["brynja-universal-hash-ghash"] != {"workspace": True, "optional": True}:
        fail("brynja-crypto GHASH dependency must remain optional and workspace-owned")
    if crypto["dependencies"]["brynja-cipher-aes"] != {"workspace": True, "optional": True}:
        fail("brynja-crypto AES dependency must remain optional and workspace-owned")
    if (crypto["dependencies"]["brynja-core"] != {"workspace": True}
            or crypto["dependencies"]["brynja-cipher-chacha"] != {"workspace": True, "optional": True}
            or crypto.get("features", {}).get("hazmat-chacha20") != [
                "dep:brynja-cipher-chacha", "brynja-cipher-chacha/hazmat-chacha20"]):
        fail("brynja-crypto core or opt-in ChaCha20 edge changed")
    if (crypto["dependencies"]["brynja-crypto-cpu"] != {"workspace": True, "optional": True}
            or crypto.get("features", {}).get("cpu") != ["dep:brynja-crypto-cpu", "brynja-universal-hash-ghash?/cpu"]
            or crypto.get("features", {}).get("default") != []):
        fail("brynja-crypto CPU authority must remain explicit and default-off")
    if core.get("features") != {"default": []}:
        fail("hash core feature boundary changed")
    if manifest.get("features") != {
        "general-sha512-t": [],
        "batch-execution": ["cpu", "brynja-crypto-cpu/sha256-batch"],
        "hardened-batch-execution": ["cpu", "brynja-crypto-cpu/sha256-hardened-batch"],
        "hardened-batch512-execution": ["cpu", "general-sha512-t", "brynja-crypto-cpu/sha512-hardened-batch"],
        "batch512-execution": ["cpu", "general-sha512-t", "brynja-crypto-cpu/sha512-batch"],
        "default": [],
        "cpu": ["dep:brynja-crypto-cpu"],
        "static-execution": ["cpu", "brynja-crypto-cpu/static-execution"],
        "runtime-execution": ["static-execution", "brynja-crypto-cpu/runtime-execution"],
        "hardened-execution": ["static-execution", "brynja-crypto-cpu/hardened-execution"],
    }:
        fail("SHA-2 feature boundary changed")

    policy = tomllib.loads((root / PACKAGE_POLICY).read_text(encoding="utf-8"))
    expected = {
        "brynja-hash-core": {
            "class": "modern-shared",
            "publish": "crates-io",
            "required": [],
            "optional": {},
        },
        "brynja-hash-sha2": {
            "class": "modern-shared",
            "publish": "crates-io",
            "required": ["brynja-core", "brynja-hash-core"],
            "optional": {"cpu": "brynja-crypto-cpu"},
            "features": ["general-sha512-t", "static-execution", "runtime-execution", "hardened-execution", "batch-execution"],
        },
    }
    for name, entry in expected.items():
        if policy["packages"].get(name) != entry:
            fail(f"{name} package classification changed")
