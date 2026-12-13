"""Validate resolved feature and package isolation against Cargo's graph."""

from __future__ import annotations

import facade_workspace_policy as facade_policy
import parallelhash_workspace_policy as execution_policy
import strict_workspace_policy as strict_policy

MODERN_CLASSES = frozenset({
    "modern-facade", "modern-router", "modern-engine", "modern-shared",
    "platform-adapter", "protocol-adapter", "cpu-backend",
})
LEGACY_CLASSES = frozenset({"legacy-facade", "legacy-engine"})


def resolved_edges(document: dict) -> dict[str, set[str]]:
    resolve = document.get("resolve")
    if not isinstance(resolve, dict):
        raise ValueError("Cargo metadata is missing the resolved graph")
    return {
        node["id"]: {dependency["pkg"] for dependency in node["deps"]}
        for node in resolve["nodes"]
    }


def reachable_names(
    root: str,
    names: dict[str, str],
    packages_by_id: dict[str, dict],
    edges: dict[str, set[str]],
) -> set[str]:
    pending = [names[root]]
    seen: set[str] = set()
    while pending:
        package_id = pending.pop()
        if package_id in seen:
            continue
        seen.add(package_id)
        pending.extend(edges.get(package_id, set()))
    return {packages_by_id[package_id]["name"] for package_id in seen}


def validate_resolved_mode(
    document: dict,
    mode: str,
    packages: dict[str, dict],
    packages_by_id: dict[str, dict],
    names: dict[str, str],
    policy: dict[str, dict],
) -> None:
    edges = resolved_edges(document)
    nodes = {node["id"]: node for node in document["resolve"]["nodes"]}
    for name, package in packages.items():
        entry = policy[name]
        expected_dependencies = set(entry["required"]) | set(execution_policy.dev_names(name, entry))
        expected_features: set[str] = set()
        if mode == "all-features":
            expected_dependencies.update(execution_policy.optional_names(entry))
            expected_features.update(package["features"])
        if name == "brynja-hash-sha2":
            # Cargo metadata resolves all workspace members together. The host
            # adapter is a root and explicitly enables this optional edge even
            # in the no-default-features metadata run. Facade isolation is
            # checked below after removing that unrelated root's unification.
            expected_dependencies.add("brynja-crypto-cpu")
            expected_features.add("cpu")
        if name == "brynja-legacy-sha1":
            # Explicit hosted legacy workspace root enables only the local
            # cpu feature; it adds no dependency to the portable leaf.
            expected_features.add("cpu")
        if name == "brynja-legacy-md5":
            # The separate hosted root enables CPU visibility and its bounded
            # batch prerequisite, never the evidence-execution feature.
            expected_features.update(("cpu", "batch"))
        if mode == "no-default-features" and name == "brynja-crypto-cpu":
            expected_dependencies.add("brynja-core")
            expected_features.update(("hardened-execution", "static-execution", "runtime-execution"))
        if mode == "no-default-features" and name == "brynja-crypto-cpu-std":
            expected_features.add("runtime-execution")
        if mode == "no-default-features":
            if name == "brynja-cipher-chacha":
                # Unified by the standalone portable AEAD workspace member.
                expected_features.add("hazmat-chacha20")
            expected_features.update(strict_policy.UNIFIED.get(name, []))
            expected_dependencies.update(strict_policy.EDGES.get(name, []))
        package_id = names[name]
        actual_dependencies = {
            packages_by_id[dependency_id]["name"]
            for dependency_id in edges.get(package_id, set())
        }
        if actual_dependencies != expected_dependencies:
            raise ValueError(f"{name} resolved {mode} dependency graph drifted")
        actual_features = set(nodes[package_id].get("features", []))
        if mode == "no-default-features":
            actual_features.discard("default")
        if actual_features != expected_features:
            raise ValueError(f"{name} resolved {mode} feature set drifted")

    production = execution_policy.production_edges(document, packages, names, policy)
    modern_edges = {identity: set(deps) for identity, deps in production.items()}
    modern_edges[names["brynja-hash-sha2"]].discard(names["brynja-crypto-cpu"])
    modern_edges[names["brynja-hash-sha3"]].discard(names["brynja-crypto-cpu"])
    modern = reachable_names("brynja", names, packages_by_id, modern_edges)
    if any(policy[name]["class"] not in MODERN_CLASSES for name in modern):
        raise ValueError("modern facade reaches a non-modern package class")
    legacy = reachable_names("brynja-legacy", names, packages_by_id, edges)
    if any(policy[name]["class"] not in LEGACY_CLASSES for name in legacy):
        raise ValueError("legacy facade reaches a non-legacy package class")
    expected_legacy = {"brynja-legacy"}
    if mode == "all-features":
        expected_legacy.update(policy["brynja-legacy"]["optional"].values())
    if legacy != expected_legacy:
        raise ValueError(f"legacy facade {mode} graph is incomplete")
    quic = reachable_names("brynja-quic-tls", names, packages_by_id, edges)
    forbidden_quic = {"brynja-tls", "brynja-tls12", "brynja-tls13"}
    if forbidden_quic.intersection(quic):
        raise ValueError("QUIC reaches stream TLS or its multi-version router")
    if "brynja-tls13-handshake" not in quic:
        raise ValueError("QUIC does not reach the recordless TLS 1.3 handshake")
    adapter = reachable_names("brynja-sanitization", names, packages_by_id, edges)
    if adapter != {"brynja-sanitization", "brynja-core", "sanitization"}:
        raise ValueError("sanitization adapter resolved graph drifted")
    sanitization_id = next(
        package_id
        for package_id, package in packages_by_id.items()
        if package["name"] == "sanitization"
    )
    owners = {
        packages_by_id[owner]["name"]
        for owner, dependencies in edges.items()
        if sanitization_id in dependencies
    }
    if owners != {"brynja-sanitization"}:
        raise ValueError("sanitization external dependency escaped its adapter")
    external_node = nodes.get(sanitization_id)
    if external_node is None or external_node.get("features") != []:
        raise ValueError("sanitization activated an unadmitted feature")
    if edges.get(sanitization_id, set()):
        raise ValueError("sanitization activated a transitive package")
    cpu = reachable_names("brynja-crypto-cpu", names, packages_by_id, edges)
    # The admitted ParallelHash test root unifies hardened CPU features even
    # in workspace no-default metadata; production manifests stay default-off.
    expected_cpu = {"brynja-crypto-cpu", "brynja-core"}
    if cpu != expected_cpu:
        raise ValueError("CPU all-feature closure must contain only its first-party clearing owner")
    detector = reachable_names("brynja-crypto-cpu-std", names, packages_by_id, edges)
    expected_detector = {
        "brynja-core",
        "brynja-crypto-cpu",
        "brynja-crypto-cpu-std",
        "brynja-hash-core",
        "brynja-hash-sha2",
    }
    expected_detector.update(("brynja-hash-sha3", "brynja-mac-kmac", "brynja-hash-tuple"))
    expected_detector.add("brynja-mac-hmac")  # Mandatory strict facade root unifies this edge.
    if detector != expected_detector:
        raise ValueError("host CPU detector package graph drifted")
    parallel_executor = reachable_names(
        "brynja-hash-parallel-std", names, packages_by_id, production
    )
    expected_parallel_executor = {
        "brynja-core",
        "brynja-hash-parallel",
        "brynja-hash-parallel-std",
        "brynja-hash-core",
        "brynja-hash-sha3",
    }
    expected_parallel_executor.update(("brynja-crypto-cpu", "brynja-crypto-cpu-std", "brynja-hash-sha2", "brynja-mac-kmac", "brynja-hash-tuple"))
    expected_parallel_executor.add("brynja-mac-hmac")
    if parallel_executor != expected_parallel_executor:
        raise ValueError("ParallelHash std executor package graph drifted")
    facade_policy.validate_isolation(modern, modern_edges, names,
                                     packages_by_id, reachable_names)
