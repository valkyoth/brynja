#!/usr/bin/env python3
"""Exercise positive and negative package-class and feature-graph fixtures."""

from __future__ import annotations

import copy
import cpu_workspace_fixtures
import md5_workspace_fixtures
import parallelhash_workspace_fixtures
import strict_workspace_policy
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import legacy_hmac_workspace_policy as legacy_hmac_policy
from pathlib import Path

VALIDATOR = Path(__file__).with_name("validate-workspace-metadata.py")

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

def test_baselines(no_default: dict, all_features: dict) -> None:
    for document, mode in (
        (no_default, "no-default-features"),
        (all_features, "all-features"),
    ):
        accepted = validator_result(document, mode)
        if accepted.returncode != 0:
            raise AssertionError(
                f"workspace validator rejected {mode}: {accepted.stderr}"
            )
    md5_workspace_fixtures.check(no_default, all_features, package, node, require_rejection)
    strict_workspace_policy.regressions(all_features, dependency, package, require_rejection)
    for name, feature in (("brynja-legacy-sha1", "hardened-execution"), ("brynja-legacy-sha1-std", "runtime-hardened-execution"), ("brynja-legacy-sha1-std", "strict-execution"), ("brynja-legacy-md5-std", "strict-execution"), ("brynja-legacy-md5-std", "strict-acceleration"), ("brynja-legacy-sha1-std", "strict-acceleration"),
                          ("brynja-crypto-cpu-std", "protected-memory"), ("brynja-crypto-cpu-std", "strict-sha2"), ("brynja-crypto-cpu-std", "strict-sha2-acceleration"), ("brynja-crypto-cpu-std", "strict-sha3"), ("brynja-crypto-cpu-std", "strict-sha3-acceleration"), ("brynja-crypto-cpu-std", "strict-kmac"), ("brynja-crypto-cpu-std", "strict-kmac-acceleration"), ("brynja-crypto-cpu-std", "strict-tuplehash"), ("brynja-crypto-cpu-std", "strict-tuplehash-acceleration"), ("brynja-crypto-cpu-std", "strict-batch"), ("brynja-hash-parallel-std", "strict-acceleration")):
        for key, replacement in ((feature, []), ("default", [feature])):
            changed = copy.deepcopy(all_features)
            package(changed, name)["features"][key] = replacement
            require_rejection(changed, "all-features", "feature policy differs", "weakened opt-in SHA-1 or protected-storage feature closure")
    for feature, replacement in (
        ("default", ["hardened-execution"]),
        ("default", ["runtime-execution"]),
        ("hardened-execution", []),
        ("hardened-execution", ["brynja-hash-sha3/static-execution"]),
        ("runtime-execution", ["brynja-hash-sha3/runtime-execution"]),
    ):
        for name in ("brynja-mac-kmac", "brynja-hash-tuple"):
            changed = copy.deepcopy(all_features)
            package(changed, name)["features"][feature] = replacement
            require_rejection(changed, "all-features", "feature policy differs",
                              f"a weakened or default-on {name} execution feature closure")
    for replacement in ([], ["static-execution"], ["brynja-crypto-cpu/runtime-execution"]):
        changed = copy.deepcopy(all_features)
        package(changed, "brynja-hash-sha3")["features"]["hardened-execution"] = replacement
        require_rejection(changed, "all-features", "feature policy differs",
                          "a weakened hardened Keccak feature closure")

def test_inventory_and_names(baseline: dict) -> None:
    ambiguous = copy.deepcopy(baseline)
    package(ambiguous, "brynja-legacy-ssl2")["name"] = "brynja-ssl2"
    require_rejection(
        ambiguous,
        "all-features",
        "workspace differs from package policy",
        "an ambiguously named legacy crate",
    )

    deprecated = copy.deepcopy(baseline)
    package(deprecated, "brynja-legacy-ssl2")["name"] = "brynja-historical-ssl2"
    require_rejection(
        deprecated,
        "all-features",
        "workspace differs from package policy",
        "the deprecated historical prefix",
    )

    missing = copy.deepcopy(baseline)
    removed = package_id(missing, "brynja-proofs")
    missing["workspace_members"].remove(removed)
    require_rejection(
        missing,
        "all-features",
        "external packages entered",
        "an unclassified workspace package",
    )

def test_manifest_classes(baseline: dict) -> None:
    published_legacy = copy.deepcopy(baseline)
    package(published_legacy, "brynja-legacy-ssl2")["publish"] = ["crates-io"]
    require_rejection(
        published_legacy,
        "all-features",
        "publication class is not enforced",
        "a publishable legacy engine",
    )

    published_repository = copy.deepcopy(baseline)
    package(published_repository, "brynja-research-ssl1")["publish"] = [
        "crates-io"
    ]
    require_rejection(
        published_repository,
        "all-features",
        "publication class is not enforced",
        "a publishable research crate",
    )

    wrong_edition = copy.deepcopy(baseline)
    package(wrong_edition, "brynja-core")["edition"] = "2021"
    require_rejection(
        wrong_edition,
        "all-features",
        "must use Rust edition 2024",
        "edition drift",
    )

    binary_target = copy.deepcopy(baseline)
    package(binary_target, "brynja-core")["targets"][0]["kind"] = ["bin"]
    require_rejection(
        binary_target,
        "all-features",
        "target must be a library only",
        "a binary product target",
    )

    escaped_library = copy.deepcopy(baseline)
    package(escaped_library, "brynja-core")["targets"][0]["src_path"] = (
        "/tmp/unreviewed-brynja-core.rs"
    )
    require_rejection(
        escaped_library,
        "all-features",
        "library source escaped its classified package",
        "a library source outside the unsafe inventory",
    )

    wrong_repository = copy.deepcopy(baseline)
    package(wrong_repository, "brynja-core")["repository"] = (
        "https://example.invalid/brynja"
    )
    require_rejection(
        wrong_repository,
        "all-features",
        "unexpected repository metadata",
        "repository metadata drift",
    )


def test_dependency_contracts(baseline: dict) -> None:
    for flags in ([], ["chacha20-sse2"], ["hazmat-chacha20", "chacha20-neon"]):
        wrong = copy.deepcopy(baseline)
        dependency(wrong, "brynja-aead-chacha20poly1305", "brynja-cipher-chacha")["features"] = flags
        require_rejection(wrong, "all-features", "directly enables features on brynja-cipher-chacha",
                          "missing portable cipher or accidentally admitted acceleration")
    external = copy.deepcopy(baseline)
    dependency(external, "brynja-pki", "brynja-encoding-der")["source"] = (
        "registry+https://github.com/rust-lang/crates.io-index"
    )
    require_rejection(
        external,
        "all-features",
        "external dependency",
        "a registry dependency",
    )

    wrong_pin = copy.deepcopy(baseline)
    dependency(wrong_pin, "brynja-pki", "brynja-encoding-der")["req"] = "^0.1"
    require_rejection(
        wrong_pin,
        "all-features",
        "must pin brynja-encoding-der",
        "a non-exact workspace dependency",
    )

    default_features = copy.deepcopy(baseline)
    dependency(default_features, "brynja-pki", "brynja-encoding-der")[
        "uses_default_features"
    ] = False
    require_rejection(
        default_features,
        "all-features",
        "default-feature policy drifted",
        "workspace dependency default-feature drift",
    )

    optionality = copy.deepcopy(baseline)
    dependency(optionality, "brynja", "brynja-dtls")["optional"] = False
    require_rejection(
        optionality,
        "all-features",
        "optionality drifted",
        "an optional boundary made mandatory",
    )

    legacy_dependency = copy.deepcopy(baseline)
    package(legacy_dependency, "brynja-legacy-ssl2")["dependencies"].append(
        copy.deepcopy(dependency(legacy_dependency, "brynja-pki", "brynja-encoding-der"))
    )
    require_rejection(
        legacy_dependency,
        "all-features",
        "dependency policy mismatch",
        "an undeclared legacy-to-modern dependency",
    )

    wrong_admitted_pin = copy.deepcopy(baseline)
    dependency(wrong_admitted_pin, "brynja-sanitization", "sanitization")["req"] = "^2"
    require_rejection(
        wrong_admitted_pin,
        "all-features",
        "must pin sanitization to =2.2.1",
        "a floating sanitization adapter pin",
    )

    admitted_defaults = copy.deepcopy(baseline)
    dependency(admitted_defaults, "brynja-sanitization", "sanitization")[
        "uses_default_features"
    ] = True
    require_rejection(
        admitted_defaults,
        "all-features",
        "default-feature policy drifted for sanitization",
        "sanitization upstream defaults",
    )

    admitted_feature = copy.deepcopy(baseline)
    dependency(admitted_feature, "brynja-sanitization", "sanitization")["features"] = [
        "zeroize-interop"
    ]
    require_rejection(
        admitted_feature,
        "all-features",
        "directly enables features on sanitization",
        "sanitization feature activation",
    )

    version_drift = copy.deepcopy(baseline)
    package(version_drift, "sanitization")["version"] = "2.0.3"
    require_rejection(
        version_drift,
        "all-features",
        "admitted external version drifted",
        "sanitization package version drift",
    )


def test_feature_contracts(baseline: dict) -> None:
    cpu_workspace_fixtures.check(baseline, package, require_rejection)


def test_resolved_isolation(all_features: dict, no_default: dict) -> None:
    modern_leak = copy.deepcopy(all_features)
    node(modern_leak, "brynja")["deps"].append(
        graph_dependency(modern_leak, "brynja", "brynja-legacy-ssl2")
    )
    require_rejection(
        modern_leak,
        "all-features",
        "resolved all-features dependency graph drifted",
        "a modern-to-legacy resolved edge",
    )

    legacy_leak = copy.deepcopy(all_features)
    node(legacy_leak, "brynja-legacy")["deps"].append(
        graph_dependency(legacy_leak, "brynja-legacy", "brynja-core")
    )
    require_rejection(
        legacy_leak,
        "all-features",
        "resolved all-features dependency graph drifted",
        "a legacy-to-modern resolved edge",
    )

    missing_legacy = copy.deepcopy(all_features)
    ssl2 = package_id(missing_legacy, "brynja-legacy-ssl2")
    legacy = node(missing_legacy, "brynja-legacy")
    legacy["deps"] = [item for item in legacy["deps"] if item["pkg"] != ssl2]
    require_rejection(
        missing_legacy,
        "all-features",
        "resolved all-features dependency graph drifted",
        "an incomplete legacy all-feature graph",
    )

    missing_engine = copy.deepcopy(all_features)
    tls12 = package_id(missing_engine, "brynja-tls12")
    router = node(missing_engine, "brynja-tls")
    router["deps"] = [item for item in router["deps"] if item["pkg"] != tls12]
    require_rejection(
        missing_engine,
        "all-features",
        "resolved all-features dependency graph drifted",
        "an evergreen router without TLS 1.2",
    )

    quic_stream = copy.deepcopy(all_features)
    node(quic_stream, "brynja-quic-tls")["deps"].append(
        graph_dependency(quic_stream, "brynja-quic-tls", "brynja-tls13")
    )
    require_rejection(
        quic_stream,
        "all-features",
        "resolved all-features dependency graph drifted",
        "a QUIC-to-stream-TLS dependency",
    )

    no_default_optional = copy.deepcopy(no_default)
    node(no_default_optional, "brynja")["deps"].append(
        graph_dependency(no_default_optional, "brynja", "brynja-dtls")
    )
    require_rejection(
        no_default_optional,
        "no-default-features",
        "resolved no-default-features dependency graph drifted",
        "optional DTLS activation without a feature",
    )

    facade_adapter = copy.deepcopy(all_features)
    node(facade_adapter, "brynja")["deps"].append(
        graph_dependency(facade_adapter, "brynja", "brynja-sanitization")
    )
    require_rejection(
        facade_adapter,
        "all-features",
        "resolved all-features dependency graph drifted",
        "facade activation of the sanitization adapter",
    )

    facade_detector = copy.deepcopy(all_features)
    node(facade_detector, "brynja")["deps"].append(
        graph_dependency(facade_detector, "brynja", "brynja-crypto-cpu-std")
    )
    require_rejection(
        facade_detector,
        "all-features",
        "resolved all-features dependency graph drifted",
        "host CPU detector smuggling through the facade",
    )

    facade_cpu = copy.deepcopy(all_features)
    node(facade_cpu, "brynja")["deps"].append(
        graph_dependency(facade_cpu, "brynja", "brynja-crypto-cpu")
    )
    require_rejection(
        facade_cpu,
        "all-features",
        "resolved all-features dependency graph drifted",
        "CPU package smuggling through the facade",
    )

    engine_cpu = copy.deepcopy(all_features)
    node(engine_cpu, "brynja-tls13")["deps"].append(
        graph_dependency(engine_cpu, "brynja-tls13", "brynja-crypto-cpu")
    )
    require_rejection(
        engine_cpu,
        "all-features",
        "resolved all-features dependency graph drifted",
        "CPU package smuggling through a protocol engine",
    )

    upstream_feature = copy.deepcopy(all_features)
    node(upstream_feature, "sanitization")["features"] = ["zeroize-interop"]
    require_rejection(
        upstream_feature,
        "all-features",
        "sanitization activated an unadmitted feature",
        "resolved upstream feature activation",
    )


def test_keylog_isolation(baseline: dict) -> None:
    support = package(baseline, "brynja-test-support")
    dependency_names = [item["name"] for item in support["dependencies"]]
    if support["publish"] != [] or dependency_names != ["brynja-core"]:
        raise AssertionError("test support is not repository-isolated")
    support_id = package_id(baseline, "brynja-test-support")
    for owner in (
        "brynja",
        "brynja-core",
        "brynja-crypto",
        "brynja-pki",
        "brynja-platform",
        "brynja-tls",
        "brynja-tls12",
        "brynja-tls13",
        "brynja-tls13-handshake",
        "brynja-dtls",
        "brynja-quic-tls",
    ):
        if any(item["pkg"] == support_id for item in node(baseline, owner)["deps"]):
            raise AssertionError(f"production package reaches key logging: {owner}")


def reject_invalid_and_exhausted(baseline: dict) -> None:
    published = copy.deepcopy(baseline)
    package(published, "brynja-test-support")["publish"] = ["crates-io"]
    require_rejection(
        published,
        "all-features",
        "publication class is not enforced",
        "publishable key-log test support",
    )

    production_edge = copy.deepcopy(baseline)
    node(production_edge, "brynja")["deps"].append(
        graph_dependency(production_edge, "brynja", "brynja-test-support")
    )
    require_rejection(
        production_edge,
        "all-features",
        "resolved all-features dependency graph drifted",
        "production key-log dependency smuggling",
    )


def test_shared_legacy_hmac_pin() -> None:
    root = Path(__file__).resolve().parents[2]
    workspace = tomllib.loads((root / "Cargo.toml").read_text())
    consumers = {name: tomllib.loads((root / "crates" / name / "Cargo.toml").read_text())
                 for name in legacy_hmac_policy.SHARED_HMAC_CONSUMERS}
    validate = legacy_hmac_policy.validate_shared_hmac_pin
    validate(workspace, consumers)
    def rejected(workspace, consumers):
        try:
            validate(workspace, consumers)
        except ValueError:
            return
        raise AssertionError("accepted duplicated/overridden legacy HMAC dependency")
    for field, value in (("version", "0.1"), ("default-features", True),
                         ("path", "crates/brynja-mac-hmac"), ("features", ["sha1-execution"])):
        changed = copy.deepcopy(workspace)
        changed["workspace"]["dependencies"]["brynja-legacy-hmac"][field] = value
        rejected(changed, consumers)
    for name in consumers:
        for value in ({"path": "../brynja-legacy-hmac", "version": "=0.1.1", "default-features": False},
                      {"workspace": True, "features": ["sha1-execution"]},
                      {"workspace": True, "default-features": True}, {}):
            changed = copy.deepcopy(consumers)
            changed[name]["dependencies"]["brynja-legacy-hmac"] = value
            rejected(workspace, changed)
    print("Shared legacy HMAC pin rejects 12 inheritance/version/feature regressions")


def test_facade_feature_guide(document: dict) -> None:
    guide = (VALIDATOR.resolve().parents[2] / "docs/facade-features.md").read_text()
    table = guide.split("| Feature(s) on either facade |", 1)[1].split("\n\n", 1)[0]
    shared = {name for line in table.splitlines() if line.startswith("| `")
              for name in re.findall(r"`([a-z0-9-]+)`", line.split("|")[1])}
    for crate, extra in (("brynja-crypto", set()), ("brynja", {"dtls", "quic", "platform"})):
        declared = set(package(document, crate)["features"]) - {"default"}
        if declared != shared | extra:
            raise AssertionError(f"{crate}: manifest and feature guide disagree: {declared ^ (shared | extra)}")


def main() -> int:
    test_shared_legacy_hmac_pin()
    no_default = metadata("--no-default-features")
    all_features = metadata("--all-features")
    test_facade_feature_guide(all_features)
    test_baselines(no_default, all_features)
    parallelhash_workspace_fixtures.check(no_default, all_features, package, node, dependency, require_rejection)
    test_inventory_and_names(all_features)
    test_manifest_classes(all_features)
    test_dependency_contracts(all_features)
    test_feature_contracts(all_features)
    test_resolved_isolation(all_features, no_default)
    test_keylog_isolation(all_features)
    for modern in ("brynja", "brynja-crypto", "brynja-pki", "brynja-encoding-der"):
        for legacy in ("brynja-legacy-sha1", "brynja-legacy-md5", "brynja-legacy-hmac", "brynja-legacy-hkdf"):
            smuggled = copy.deepcopy(all_features)
            node(smuggled, modern)["deps"].append(
                graph_dependency(smuggled, modern, legacy)
            )
            require_rejection(
                smuggled, "all-features", "resolved all-features dependency graph drifted",
                f"{legacy} smuggled into {modern}",
            )
    reject_invalid_and_exhausted(all_features)
    print("workspace policy rejects 55 package-class, external-admission, and feature-graph regressions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
