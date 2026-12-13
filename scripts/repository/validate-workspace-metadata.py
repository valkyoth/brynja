#!/usr/bin/env python3
"""Enforce every Brynja package class and resolved feature graph."""

from __future__ import annotations

import argparse
import json
import tomllib
from pathlib import Path
import parallelhash_workspace_policy as execution_policy
import strict_workspace_policy as strict_policy
import macos_workspace_policy as resident_policy
import facade_workspace_policy as facade_policy
import legacy_hmac_workspace_policy as legacy_hmac_policy
from workspace_resolved_graph import LEGACY_CLASSES, MODERN_CLASSES, validate_resolved_mode

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "package-policy.toml"
PRIVATE_CLASSES = frozenset({"repository-only", "research-only"})
ADAPTER_CLASSES = frozenset({"security-adapter", "host-adapter"})
ALL_CLASSES = MODERN_CLASSES | LEGACY_CLASSES | PRIVATE_CLASSES | ADAPTER_CLASSES
EXTERNAL = {
    "sanitization": {
        "version": "2.2.1",
        "source": "registry+https://github.com/rust-lang/crates.io-index",
        "owner": "brynja-sanitization",
    }
}
AMBIGUOUS_LEGACY_NAMES = frozenset(
    {
        "brynja-pct", "brynja-snp", "brynja-ssl1-research", "brynja-ssl2",
        "brynja-ssl3",
        "brynja-tls10",
        "brynja-tls11",
        "brynja-wtls",
    }
)
def load_policy() -> dict[str, dict]:
    legacy_hmac_policy.validate_shared_hmac_pin(
        tomllib.loads((ROOT / "Cargo.toml").read_text()),
        {name: tomllib.loads((ROOT / "crates" / name / "Cargo.toml").read_text())
         for name in legacy_hmac_policy.SHARED_HMAC_CONSUMERS},
    )
    with POLICY.open("rb") as handle:
        document = tomllib.load(handle)
    if document.get("schema") != {"version": 1}:
        raise ValueError("package policy schema must be exactly version 1")
    packages = document.get("packages")
    if not isinstance(packages, dict) or not packages:
        raise ValueError("package policy has no package inventory")
    for name, entry in packages.items():
        if entry.get("class") not in ALL_CLASSES:
            raise ValueError(f"{name} has unknown package class")
        if entry.get("publish") not in {"crates-io", "blocked", "never"}:
            raise ValueError(f"{name} has unknown publication class")
        required = entry.get("required")
        optional = entry.get("optional")
        features = entry.get("features", [])
        if (
            not isinstance(required, list)
            or not isinstance(optional, dict)
            or not isinstance(features, list)
            or any(not isinstance(feature, str) or not feature for feature in features)
            or len(features) != len(set(features))
        ):
            raise ValueError(f"{name} has malformed dependency policy")
        if "default" in features or set(features).intersection(optional):
            raise ValueError(f"{name} has ambiguous standalone feature policy")
        optional_names = execution_policy.reviewed_optional_names(name, entry)
        dependencies = required + optional_names + execution_policy.dev_names(name, entry)
        if len(dependencies) != len(set(dependencies)):
            raise ValueError(f"{name} repeats a dependency")
        if name in dependencies:
            raise ValueError(f"{name} depends on itself")
    return packages
def workspace_packages(document: dict) -> tuple[dict[str, dict], dict[str, str]]:
    members = set(document.get("workspace_members", []))
    by_id = {
        package["id"]: package
        for package in document.get("packages", [])
        if package["id"] in members
    }
    if set(by_id) != members:
        raise ValueError("workspace member metadata is incomplete")
    by_name = {package["name"]: package for package in by_id.values()}
    if len(by_name) != len(by_id):
        raise ValueError("workspace package names are not unique")
    external = {
        package["name"]: package
        for package in document.get("packages", [])
        if package["id"] not in members
    }
    if set(external) != set(EXTERNAL):
        raise ValueError(
            "external packages entered the resolved graph: "
            f"expected={sorted(EXTERNAL)}, actual={sorted(external)}"
        )
    for name, expected in EXTERNAL.items():
        package = external[name]
        if package.get("version") != expected["version"]:
            raise ValueError(f"admitted external version drifted for {name}")
        if package.get("source") != expected["source"]:
            raise ValueError(f"admitted external source drifted for {name}")
    return by_name, {name: package["id"] for name, package in by_name.items()}
def expected_publish(entry: dict) -> list[str]:
    return ["crates-io"] if entry["publish"] == "crates-io" else []
def validate_target(name: str, package: dict) -> None:
    targets = package.get("targets", [])
    libraries = [target for target in targets if target.get("kind") == ["lib"]]
    if len(libraries) != 1:
        raise ValueError(f"{name} target must be a library only")
    target = libraries[0]
    if target.get("kind") != ["lib"] or target.get("crate_types") != ["lib"]:
        raise ValueError(f"{name} target must be a library only")
    expected_library = (ROOT / "crates" / name / "src" / "lib.rs").resolve()
    if Path(target.get("src_path", "")).resolve() != expected_library:
        raise ValueError(f"{name} library source escaped its classified package")
    for extra in targets:
        if extra is target:
            continue
        source = Path(extra.get("src_path", "")).resolve()
        expected_tests = (ROOT / "crates" / name / "tests").resolve()
        if (
            extra.get("kind") != ["test"]
            or extra.get("crate_types") != ["bin"]
            or expected_tests not in source.parents
        ):
            raise ValueError(f"{name} may contain only library and integration-test targets")
    if package.get("edition") != "2024":
        raise ValueError(f"{name} must use Rust edition 2024")
    if package.get("rust_version") != "1.90":
        raise ValueError(f"{name} must declare Rust 1.90")
    if package.get("license") != "MIT OR Apache-2.0":
        raise ValueError(f"{name} has unexpected license metadata")
    expected_repository = "https://github.com/valkyoth/brynja"
    if package.get("repository") != expected_repository:
        raise ValueError(f"{name} has unexpected repository metadata")
    if package.get("homepage") is not None:
        raise ValueError(f"{name} has unexpected homepage metadata")
    expected_manifest = (ROOT / "crates" / name / "Cargo.toml").resolve()
    if Path(package.get("manifest_path", "")).resolve() != expected_manifest:
        raise ValueError(f"{name} manifest escaped its classified package directory")
    if not package.get("description"):
        raise ValueError(f"{name} must have a package description")

def validate_dependencies(
    name: str,
    package: dict,
    entry: dict,
    packages: dict[str, dict],
) -> None:
    required = set(entry["required"])
    optional = set(execution_policy.optional_names(entry))
    development = set(execution_policy.dev_names(name, entry))
    expected = required | optional | development
    dependencies = package.get("dependencies", [])
    actual = {dependency["name"] for dependency in dependencies}
    if actual != expected:
        raise ValueError(
            f"{name} dependency policy mismatch: "
            f"missing={sorted(expected - actual)}, extra={sorted(actual - expected)}"
        )
    for dependency in dependencies:
        dependency_name = dependency["name"]
        external = dependency_name in EXTERNAL
        if external:
            expected_external = EXTERNAL[dependency_name]
            if name != expected_external["owner"]:
                raise ValueError(f"external dependency owner drifted: {name} -> {dependency_name}")
            if dependency.get("source") != expected_external["source"]:
                raise ValueError(f"admitted external source drifted for {dependency_name}")
            if dependency.get("path") is not None:
                raise ValueError(f"admitted external path override: {dependency_name}")
        elif dependency.get("source") is not None or dependency.get("path") is None:
            raise ValueError(f"external dependency: {name} -> {dependency_name}")
        kind = "dev" if dependency_name in development else None
        target = execution_policy.cpu_target(name, dependency_name)
        if dependency.get("kind") != kind or dependency.get("target") != target:
            raise ValueError(f"{name} dependency kind/target drifted")
        if dependency.get("optional") != (dependency_name in optional):
            raise ValueError(f"{name} optionality drifted for {dependency_name}")
        allowed_features = (
            ["cpu"]
            if (name, dependency_name) in {
                ("brynja-crypto-cpu-std", "brynja-hash-sha2"),
                ("brynja-legacy-sha1-std", "brynja-legacy-sha1"),
                ("brynja-legacy-md5-std", "brynja-legacy-md5"),
            }
            else []
        )
        admitted = execution_policy.direct_features(name, dependency_name)
        if name == "brynja-strict":
            admitted = strict_policy.DIRECT.get(dependency_name)
        if (name, dependency_name) == ("brynja-mac-hmac", "brynja-hash-sha2"):
            admitted = ["general-sha512-t"]
        if admitted is not None:
            allowed_features = admitted
        if dependency.get("features") != allowed_features:
            raise ValueError(f"{name} directly enables features on {dependency_name}")
        legacy_hash = legacy_hmac_policy.no_defaults(name, dependency_name)
        if dependency.get("uses_default_features") is not (not external and name != "brynja-strict" and not legacy_hash):
            raise ValueError(f"{name} default-feature policy drifted for {dependency_name}")
        version = EXTERNAL[dependency_name]["version"] if external else packages[dependency_name]["version"]
        expected_req = f"={version}"
        if dependency.get("req") != expected_req:
            raise ValueError(
                f"{name} must pin {dependency_name} to {expected_req}"
            )

def validate_features(name: str, package: dict, entry: dict) -> None:
    expected = {"default": []}
    expected.update({
        feature: [f"dep:{name}" for name in execution_policy.feature_dependencies(dependency)]
        for feature, dependency in entry["optional"].items()
    })
    expected.update({feature: [] for feature in entry.get("features", [])})
    if name == "brynja-strict":
        expected = strict_policy.FEATURES
    if name == "brynja-cipher-chacha":
        for feature in ("chacha20-sse2", "chacha20-neon"):
            expected[feature] = ["hazmat-chacha20", "dep:brynja-crypto-cpu", "brynja-crypto-cpu/" + feature]
    if name == "brynja-mac-poly1305":
        expected["poly1305-avx2"] = ["dep:brynja-crypto-cpu", "brynja-crypto-cpu/poly1305-avx2"]
        expected["poly1305-neon"] = ["dep:brynja-crypto-cpu", "brynja-crypto-cpu/poly1305-neon"]
        expected["poly1305-rvv"] = ["dep:brynja-crypto-cpu", "brynja-crypto-cpu/poly1305-rvv"]
    if name in legacy_hmac_policy.FEATURE_SETS:
        expected = legacy_hmac_policy.FEATURE_SETS[name]
    if name == "brynja-mac-hmac":
        expected["hardened-execution"] = ["dep:brynja-crypto-cpu", "brynja-crypto-cpu/hardened-execution", "brynja-hash-sha2/hardened-execution", "brynja-hash-sha3/hardened-execution"]
        expected["runtime-execution"] = ["hardened-execution", "brynja-crypto-cpu/runtime-execution", "brynja-hash-sha2/runtime-execution", "brynja-hash-sha3/runtime-execution"]
    if name == "brynja-crypto-cpu":
        expected["poly1305-avx2"] = ["dep:brynja-core"]
        expected["poly1305-neon"] = ["dep:brynja-core"]
        expected["poly1305-rvv"] = ["dep:brynja-core"]
        expected["aes-static-execution"] = []
        expected["aes-runtime-execution"] = ["aes-static-execution"]
        expected["ghash-runtime-execution"] = []
        expected["sha256-hardened-batch"] = ["dep:brynja-core"]
        expected["sha512-hardened-batch"] = ["dep:brynja-core"]
        expected["keccak-hardened-batch"] = ["dep:brynja-core"]
        expected["keccak-batch"] = ["static-execution"]
        expected["sha256-batch"] = ["static-execution"]
        expected["sha512-batch"] = ["static-execution"]
        expected["runtime-execution"] = ["static-execution"]
        expected["hardened-execution"] = ["static-execution", "dep:brynja-core"]
    if name == "brynja-crypto-cpu-std":
        expected["aes-runtime-execution"] = ["brynja-crypto-cpu/aes-runtime-execution"]
        expected.update({"strict-hmac": ["protected-memory", "dep:brynja-mac-hmac"], "strict-hmac-acceleration": ["strict-hmac", "brynja-mac-hmac/hardened-execution"]})
        expected["hmac-execution"] = ["runtime-execution", "dep:brynja-mac-hmac", "brynja-mac-hmac/runtime-execution"]
        expected.update({"strict-sha2": ["protected-memory", "brynja-hash-sha2/general-sha512-t"], "strict-sha2-acceleration": ["strict-sha2", "brynja-hash-sha2/hardened-execution"], "strict-sha3": ["protected-memory", "dep:brynja-hash-sha3"], "strict-sha3-acceleration": ["strict-sha3", "brynja-hash-sha3/hardened-execution"], "strict-kmac": ["protected-memory", "dep:brynja-mac-kmac"], "strict-kmac-acceleration": ["strict-kmac", "brynja-mac-kmac/hardened-execution"], "strict-tuplehash": ["protected-memory", "dep:brynja-hash-tuple"], "strict-tuplehash-acceleration": ["strict-tuplehash", "brynja-hash-tuple/hardened-execution"]})
        expected.update({"strict-batch": ["protected-memory", "sha256-hardened-batch", "sha512-hardened-batch", "keccak-hardened-batch", "brynja-hash-sha2/general-sha512-t"], "sha256-hardened-batch": ["brynja-crypto-cpu/sha256-hardened-batch", "brynja-hash-sha2/hardened-batch-execution"]})
        expected["sha512-hardened-batch"] = ["brynja-crypto-cpu/sha512-hardened-batch", "brynja-hash-sha2/hardened-batch512-execution"]
        expected["keccak-hardened-batch"] = ["brynja-crypto-cpu/keccak-hardened-batch", "dep:brynja-hash-sha3", "brynja-hash-sha3/hardened-batch-execution"]
        expected["keccak-batch"] = ["brynja-crypto-cpu/keccak-batch", "dep:brynja-hash-sha3", "brynja-hash-sha3/batch-execution"]
        expected["sha256-batch"] = ["brynja-crypto-cpu/sha256-batch", "brynja-hash-sha2/batch-execution"]
        expected["sha512-batch"] = ["brynja-crypto-cpu/sha512-batch", "brynja-hash-sha2/batch512-execution"]
        expected["runtime-execution"] = ["brynja-crypto-cpu/runtime-execution"]
        expected["sponge-execution"] = ["runtime-execution", "dep:brynja-hash-sha3", "brynja-hash-sha3/runtime-execution"]
    if name in {"brynja-hash-sha2", "brynja-hash-sha3"}:
        expected["hardened-execution"] = ["static-execution", "brynja-crypto-cpu/hardened-execution"]
        expected["static-execution"] = ["cpu", "brynja-crypto-cpu/static-execution"]
        expected["runtime-execution"] = ["static-execution", "brynja-crypto-cpu/runtime-execution"]
    if name == "brynja-hash-sha2":
        expected["hardened-batch-execution"] = ["cpu", "brynja-crypto-cpu/sha256-hardened-batch"]
        expected["hardened-batch512-execution"] = ["cpu", "general-sha512-t", "brynja-crypto-cpu/sha512-hardened-batch"]
        expected["batch-execution"] = ["cpu", "brynja-crypto-cpu/sha256-batch"]
        expected["batch512-execution"] = ["cpu", "general-sha512-t", "brynja-crypto-cpu/sha512-batch"]
    if name == "brynja-hash-sha3":
        expected["hardened-batch-execution"] = ["cpu", "brynja-crypto-cpu/keccak-hardened-batch"]
        expected["batch-execution"] = ["cpu", "brynja-crypto-cpu/keccak-batch"]
    if name == "brynja-legacy-md5":
        # CPU includes bounded portable batching, but not the evidence-only key.
        expected["cpu"] = ["batch"]
        expected["execution"] = ["cpu"]
        expected["hardened-execution"] = ["cpu"]
    if name == "brynja-legacy-md5-std":
        expected.update({"strict-execution": ["dep:brynja-core", "dep:brynja-crypto-cpu-std", "brynja-crypto-cpu-std/protected-memory"], "strict-acceleration": ["strict-execution", "brynja-legacy-md5/hardened-execution"]})
        expected["runtime-execution"] = ["brynja-legacy-md5/execution"]
        expected["runtime-hardened-execution"] = ["brynja-legacy-md5/hardened-execution"]
    if name == "brynja-legacy-sha1":
        expected["execution"] = ["cpu"]
        expected["hardened-execution"] = ["cpu"]
    if name == "brynja-legacy-sha1-std":
        expected.update({"strict-execution": ["dep:brynja-core", "dep:brynja-crypto-cpu-std", "brynja-crypto-cpu-std/protected-memory"], "strict-acceleration": ["strict-execution", "brynja-legacy-sha1/hardened-execution"]})
        expected["runtime-execution"] = ["brynja-legacy-sha1/execution"]
        expected["runtime-hardened-execution"] = ["runtime-execution", "brynja-legacy-sha1/hardened-execution"]
    if name in {"brynja-mac-kmac", "brynja-hash-tuple", "brynja-hash-parallel"}:
        expected["hardened-execution"] = ["brynja-hash-sha3/hardened-execution"]
        expected["runtime-execution"] = ["hardened-execution", "brynja-hash-sha3/runtime-execution"]
    if name == "brynja-hash-parallel":
        expected["hardened-batch-execution"] = ["hardened-execution", "brynja-hash-sha3/hardened-batch-execution"]
    if name == "brynja-hash-parallel-std":
        expected.update({"runtime-execution": ["brynja-hash-parallel/runtime-execution", "dep:brynja-crypto-cpu-std", "brynja-crypto-cpu-std/runtime-execution", "dep:brynja-crypto-cpu"], "strict-execution": ["dep:brynja-crypto-cpu-std", "brynja-crypto-cpu-std/protected-memory"], "strict-acceleration": ["strict-execution", "brynja-hash-parallel/hardened-batch-execution", "dep:brynja-crypto-cpu", "brynja-crypto-cpu/keccak-hardened-batch"]})
        expected["runtime-batch-execution"] = ["runtime-execution", "brynja-hash-parallel/hardened-batch-execution", "brynja-crypto-cpu-std/keccak-hardened-batch", "brynja-crypto-cpu/keccak-hardened-batch"]
    expected.update(resident_policy.FEATURES.get(name, {}))
    expected.update(facade_policy.FEATURES.get(name, {}))
    if package.get("features") != expected:
        raise ValueError(f"{name} feature policy differs from its package class")

def validate_manifest_inventory(
    packages: dict[str, dict],
    policy: dict[str, dict],
) -> None:
    if set(packages) != set(policy):
        raise ValueError(
            "workspace differs from package policy: "
            f"missing={sorted(set(policy) - set(packages))}, "
            f"extra={sorted(set(packages) - set(policy))}"
        )
    ambiguous = sorted(AMBIGUOUS_LEGACY_NAMES.intersection(packages))
    if ambiguous:
        raise ValueError(f"legacy package lacks explicit prefix: {ambiguous}")
    deprecated = sorted(
        name
        for name in packages
        if name == "brynja-historical" or name.startswith("brynja-historical-")
    )
    if deprecated:
        raise ValueError(f"deprecated historical package name remains: {deprecated}")
    for name, package in packages.items():
        entry = policy[name]
        if package.get("source") is not None:
            raise ValueError(f"external package source: {name}")
        if package.get("publish") != expected_publish(entry):
            raise ValueError(f"{name} publication class is not enforced")
        validate_target(name, package)
        validate_dependencies(name, package, entry, packages)
        validate_features(name, package, entry)

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("metadata", type=Path)
    parser.add_argument(
        "--mode",
        required=True,
        choices=("no-default-features", "all-features"),
    )
    return parser.parse_args()

def main() -> int:
    args = parse_args()
    document = json.loads(args.metadata.read_text(encoding="utf-8"))
    policy = load_policy()
    packages_by_id = {
        package["id"]: package for package in document.get("packages", [])
    }
    packages, names = workspace_packages(document)
    validate_manifest_inventory(packages, policy)
    validate_resolved_mode(
        document,
        args.mode,
        packages,
        packages_by_id,
        names,
        policy,
    )
    print(
        f"{args.mode} graph enforces {len(packages)} classified packages, "
        "one exact adapter-owned first-party external package, and modern/legacy isolation"
    )
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
