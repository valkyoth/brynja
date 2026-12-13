"""In-memory publication plans and rejection assertions for crate policy tests."""

from __future__ import annotations

import release_policy as policy


def entry(
    previous: str,
    version: str,
    change: str,
    publish: bool,
) -> dict:
    return {
        "previous_version": previous,
        "version": version,
        "change": change,
        "publish": publish,
        "reason": "test fixture",
    }


def public_plan() -> dict:
    crates = {
        name: entry("0.3.0", "0.3.0", "unchanged", False)
        for name in policy.PUBLISH_ORDER
    }
    for name in policy.REPOSITORY_ONLY:
        crates[name] = entry("unpublished", "0.3.0", "repository", False)
    crates[policy.FACADE] = entry("0.3.5", "0.4.0", "code", True)
    return {
        "version": "0.4.0",
        "milestone": "0.4.0",
        "baseline": "0.3.5",
        "cumulative_milestones": ["0.4.0"],
        "stage": "public",
        "exceptional": False,
        "exception_reason": "",
        "crates": crates,
    }


def package(name: str, version: str, dependencies: tuple[str, ...] = ()) -> dict:
    return {
        "name": name,
        "version": version,
        "publish": [] if name in policy.REPOSITORY_ONLY else None,
        "dependencies": [
            {"name": dependency, "req": "=0.3.0"} for dependency in dependencies
        ],
    }


def packages() -> dict[str, dict]:
    result = {
        name: package(name, "0.3.0") for name in policy.PUBLISH_ORDER
    }
    result["brynja-pki"] = package("brynja-pki", "0.3.0", ("brynja-core",))
    result["brynja-tls13"] = package(
        "brynja-tls13",
        "0.3.0",
        ("brynja-core", "brynja-tls13-handshake"),
    )
    result[policy.FACADE] = package(
        policy.FACADE,
        "0.4.0",
        ("brynja-core", "brynja-tls"),
    )
    return result


def assert_fails(expected: str, function, *args) -> None:
    try:
        function(*args)
    except RuntimeError as error:
        if expected not in str(error):
            raise AssertionError(f"expected {expected!r} in {error!r}") from error
        return
    raise AssertionError("expected validation failure")
