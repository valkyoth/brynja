#!/usr/bin/env python3
"""Validation for the current exact sanitization admission decision."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tomllib
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse


RECORD = Path("security/dependency-admissions/sanitization-2.2.1.toml")
DOCUMENT = Path("docs/sanitization-admission-review.md")
CANDIDATE = Path("assurance/sanitization-admission")
PACKAGE = "sanitization"
VERSION = "2.2.1"
SOURCE_COMMIT = "4ed62faccdb5776a9bf92996bada48fb79e51ad9"
REVIEWED_COMMIT = "78552d58ced7610967f55e36d45e66eb7fd77007"
PACKAGE_SHA256 = "c1df31a051e54e3a9762c4475dca19f1a2c6cf025cd1861cd1125f82724a6516"
SELECTED_TCB_SHA256 = [
    "src/owned.rs:a159daa45728fa63e6a42a16bfb8bb5d099f7e6fd05338b7393f3f105fbf2491",
    "src/wipe_backend.rs:f4389de86ad4a1c72961cc1141cdc9f2f55f564bf54b419a30a0138868e5289a",
]
PREVIOUS_SELECTED_TCB_SHA256 = [
    "src/owned.rs:a159daa45728fa63e6a42a16bfb8bb5d099f7e6fd05338b7393f3f105fbf2491",
    "src/wipe_backend.rs:f4389de86ad4a1c72961cc1141cdc9f2f55f564bf54b419a30a0138868e5289a",
]
PROHIBITED_PACKAGES = {"zeroize", "sanitization-derive", "serde", "subtle"}
COMPILERS = [
    "1.90.0",
    "1.91.0",
    "1.92.0",
    "1.93.0",
    "1.94.0",
    "1.95.0",
    "1.96.0",
    "1.96.1",
    "1.97.0",
    "1.97.1",
    "1.98.0",
    "1.98.1",
    "1.99.0",
    "1.99.1",
    "1.100.0",
    "1.100.1",
]
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-freebsd",
    "x86_64-apple-darwin",
    "aarch64-linux-android",
    "aarch64-apple-ios",
    "thumbv7em-none-eabi",
    "riscv32imac-unknown-none-elf",
    "x86_64-unknown-none",
]
USER_AGENT = "brynja-admission-check/0.11.1 (https://github.com/valkyoth/brynja)"
MAX_DOWNLOAD = 4 * 1024 * 1024
MAX_MEMBERS = 128
MAX_UNCOMPRESSED = 8 * 1024 * 1024
ALLOWED_HOSTS = {"crates.io", "static.crates.io"}


class AdmissionError(RuntimeError):
    """The committed admission evidence is inconsistent or unsafe."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AdmissionError(message)


def read_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise AdmissionError(f"cannot read {path}: {error}") from error


def table(data: dict, name: str) -> dict:
    value = data.get(name)
    require(isinstance(value, dict), f"admission record missing [{name}]")
    return value


def validate_record(root: Path) -> dict:
    data = read_toml(root / RECORD)
    schema = table(data, "schema")
    decision = table(data, "decision")
    package = table(data, "package")
    selection = table(data, "selection")
    unsafe = table(data, "unsafe_inventory")
    verification = table(data, "verification")
    boundary = table(data, "adapter_boundary")
    rereview = table(data, "rereview")
    residual = table(data, "residual_risk")

    require(schema == {"version": 1, "milestone": "0.33.1", "reviewed_on": "2026-11-30"},
            "admission schema or review date drift")
    require(decision.get("status") == "admitted-for-v0.11.2-adapter-only",
            "admission must be adapter-only")
    require(decision.get("production_graph_changed") is True,
            "v0.33.1 must record the exact dependency update")
    require(decision.get("adapter") == "brynja-sanitization",
            "protocol-neutral adapter name drift")
    require(decision.get("legacy_adapter") == "rejected",
            "legacy sanitization split must remain rejected")
    require(decision.get("fips_boundary") == "excluded",
            "sanitization adapter must remain outside FIPS")

    expected_package = {
        "name": PACKAGE,
        "version": VERSION,
        "registry": "https://crates.io",
        "repository": "https://github.com/valkyoth/sanitization",
        "release_tag": f"v{VERSION}",
        "source_commit_sha1": SOURCE_COMMIT,
        "reviewed_code_commit_sha1": REVIEWED_COMMIT,
        "package_sha256": PACKAGE_SHA256,
        "license": "MIT OR Apache-2.0",
        "edition": "2021",
        "rust_version": "1.90",
        "no_std": True,
        "build_script": False,
        "native_links": False,
    }
    require(package == expected_package, "audited package identity or policy drift")
    require(selection.get("default_features") is False, "default features must be disabled")
    require(selection.get("features") == [], "no sanitization feature is admitted")
    require(selection.get("direct_runtime_dependencies") == [],
            "selected package must have no runtime dependency")
    require(selection.get("resolved_runtime_packages") == [PACKAGE],
            "activated graph must contain only sanitization")
    require(set(selection.get("prohibited_packages", [])) == PROHIBITED_PACKAGES,
            "prohibited package inventory drift")
    require("asm-compare" in selection.get("prohibited_features", []),
            "upstream default feature must be prohibited")
    require("zeroize-interop" in selection.get("prohibited_features", []),
            "zeroize interoperability must be prohibited")

    require(set(unsafe.get("selected_feature_tcb_files", [])) ==
            {"src/wipe_backend.rs", "src/owned.rs"}, "selected unsafe inventory drift")
    require(unsafe.get("selected_feature_tcb_sha256") == SELECTED_TCB_SHA256,
            "selected TCB hash inventory drift")
    require(unsafe.get("previous_selected_feature_tcb_version") == "2.2.0",
            "selected TCB comparison baseline drift")
    require(unsafe.get("previous_selected_feature_tcb_sha256") == PREVIOUS_SELECTED_TCB_SHA256,
            "previous selected TCB baseline changed from the 2.2.0 admission")
    require(unsafe.get("local_unsafe_authorized") is False,
            "dependency admission cannot authorize local unsafe")
    require(verification.get("compilers") == COMPILERS, "compiler evidence matrix drift")
    require(verification.get("targets") == TARGETS, "target evidence matrix drift")
    require(verification.get("additional_compile_only_targets") == ["wasm32-unknown-unknown"],
            "WASM compatibility evidence drift")
    require(verification.get("candidate_fixture") == "assurance/sanitization-admission",
            "candidate fixture binding drift")
    require("zero advisories" in verification.get("advisory_result", ""),
            "advisory result is not clean")
    require("PASS" in verification.get("upstream_pentest", ""),
            "upstream pentest result is not PASS")

    for key in (
        "explicit_dependency_selection",
        "modern_and_legacy_shared",
        "core_destruction_remains_authoritative",
    ):
        require(boundary.get(key) is True, f"adapter boundary requires {key}")
    for key in (
        "implicit_conversions",
        "foreign_trait_implementations",
        "facade_feature",
        "engine_dependency",
        "default_activation",
    ):
        require(boundary.get(key) is False, f"adapter boundary forbids {key}")
    require(boundary.get("upstream_storage") == "sanitization::SecretBytes<N>",
            "admitted upstream storage surface drift")
    require(boundary.get("non_empty_storage") is True,
            "adapter storage must reject empty ownership")
    require(boundary.get("source_failure_type") ==
            "closed payload-free brynja-owned SourceFailure",
            "adapter must reject arbitrary source error payloads")
    require(len(rereview.get("conditions", [])) >= 6, "re-review conditions are incomplete")
    require("withhold or remove" in rereview.get("failure_action", ""),
            "failed re-review must fail closed")
    require(len(residual.get("items", [])) >= 7, "residual-risk inventory is incomplete")
    return data


def validate_document(root: Path) -> None:
    try:
        document = (root / DOCUMENT).read_text(encoding="utf-8")
    except OSError as error:
        raise AdmissionError(f"cannot read {DOCUMENT}: {error}") from error
    for required in (
        "admitted only for conditional implementation",
        PACKAGE_SHA256,
        "default-features = false",
        "brynja-legacy-sanitization` is rejected",
        "cannot satisfy or imply FIPS",
        "forces a new admission review",
    ):
        require(required in document, f"admission document missing {required!r}")


def dependency_names(manifest: dict) -> set[str]:
    names: set[str] = set()
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        values = manifest.get(key, {})
        if isinstance(values, dict):
            names.update(values)
    target = manifest.get("target", {})
    if isinstance(target, dict):
        for settings in target.values():
            if isinstance(settings, dict):
                names.update(dependency_names(settings))
    return names


def validate_production_state(root: Path) -> None:
    manifests = [root / "Cargo.toml", *sorted((root / "crates").glob("*/Cargo.toml"))]
    for path in manifests:
        names = dependency_names(read_toml(path))
        allowed = path == root / "Cargo.toml" or path == root / "crates/brynja-sanitization/Cargo.toml"
        if allowed:
            continue
        require(PACKAGE not in names, f"sanitization dependency escaped adapter into {path}")
        require("zeroize" not in names, f"prohibited zeroize dependency found in {path}")
    adapter = read_toml(root / "crates/brynja-sanitization/Cargo.toml")
    dependency = table(adapter, "dependencies").get(PACKAGE)
    require(dependency == {"workspace": True}, "adapter dependency selection drift")
    workspace_dependency = table(read_toml(root / "Cargo.toml"), "workspace").get("dependencies", {}).get(PACKAGE)
    require(workspace_dependency == {"version": f"={VERSION}", "default-features": False},
            "workspace sanitization dependency selection drift")
    packages = read_toml(root / "Cargo.lock").get("package", [])
    selected = [entry for entry in packages if entry.get("name") == PACKAGE]
    require(len(selected) == 1, "workspace lock must contain one sanitization package")
    require(selected[0].get("version") == VERSION and
            selected[0].get("checksum") == PACKAGE_SHA256,
            "workspace sanitization lock identity drift")
    require(selected[0].get("dependencies") in (None, []),
            "workspace sanitization selection activated a package")
    require(all(entry.get("name") != "zeroize" for entry in packages),
            "zeroize entered the workspace lockfile")


def validate_candidate(root: Path) -> None:
    manifest = read_toml(root / CANDIDATE / "Cargo.toml")
    require(manifest.get("workspace") == {}, "candidate must be an independent workspace")
    package = table(manifest, "package")
    require(package.get("name") == "brynja-sanitization-admission-fixture",
            "candidate package identity drift")
    require(package.get("version") == "0.0.0" and package.get("publish") is False,
            "candidate must remain unpublished")
    require(package.get("rust-version") == "1.90", "candidate MSRV drift")
    dependency = table(manifest, "dependencies").get(PACKAGE)
    require(dependency == {"version": f"={VERSION}", "default-features": False},
            "candidate dependency selection drift")

    lock = read_toml(root / CANDIDATE / "Cargo.lock").get("package", [])
    require(isinstance(lock, list) and len(lock) == 2, "candidate lock graph drift")
    packages = {entry.get("name"): entry for entry in lock}
    require(set(packages) == {"brynja-sanitization-admission-fixture", PACKAGE},
            "candidate lock contains an unexpected package")
    selected = packages[PACKAGE]
    require(selected.get("version") == VERSION and selected.get("checksum") == PACKAGE_SHA256,
            "candidate lock identity or checksum drift")

    source = (root / CANDIDATE / "src/lib.rs").read_text(encoding="utf-8")
    require("#![no_std]" in source and "#![forbid(unsafe_code)]" in source,
            "candidate no_std or unsafe boundary drift")
    for prohibited in ("impl From", "impl Into", "impl core::ops::Deref", "pub inner"):
        require(prohibited not in source, f"candidate exposes prohibited boundary {prohibited}")
    for prohibited in (
        "try_from_fallible<E>",
        "try_replace_from_fallible<E>",
        "map_err(|_error|",
    ):
        require(prohibited not in source,
                f"candidate accepts or discards an arbitrary source error: {prohibited}")
    for required in (
        "CandidateSecret",
        "SecretBytes",
        "EmptySecret",
        "pub struct SourceFailure;",
        "Result<u8, SourceFailure>",
        "map_err(|SourceFailure| CandidateError::SourceFailure)",
    ):
        require(required in source, f"candidate missing frozen behavior {required}")
    require(source.count("Result<u8, SourceFailure>") == 2,
            "both fallible candidate APIs must require SourceFailure")
    require(source.count("map_err(|SourceFailure| CandidateError::SourceFailure)") == 2,
            "both fallible candidate APIs must map the closed error explicitly")


def validate_release_state(root: Path) -> None:
    release = read_toml(root / "release-crates.toml")
    metadata = table(release, "release")
    require(metadata.get("version") == metadata.get("milestone"),
            "release version and milestone differ")
    baseline = metadata.get("baseline")
    milestones = metadata.get("cumulative_milestones")
    require(isinstance(milestones, list) and milestones,
            "cumulative milestone history is empty")
    if baseline == "0.10.0":
        require(milestones[:3] == ["0.11.0", "0.11.1", "0.11.2"],
                "cumulative milestone history lost the v0.11.2 adapter boundary")
    else:
        require(baseline in {"0.20.0", "0.25.3", "0.30.6"},
                "post-publication cumulative baseline drift")
        crates = table(release, "crates")
        adapter = table(crates, "brynja-sanitization")
        # The third-party sanitization admission above is independent of the
        # first-party adapter's coordinated publication version. Preserve the
        # old non-publication state and admit only the reviewed dependency bump.
        unchanged = (adapter.get("version") == "0.1.1" and
                     adapter.get("change") in {"unchanged", "metadata", "dependency"} and
                     adapter.get("publish") is False)
        dependency_release = (adapter.get("version") == "0.1.2" and
                              adapter.get("change") == "dependency" and
                              adapter.get("publish") is True and
                              metadata.get("stage") == "public")
        checkpoint = {"0.25.3": "0.1.2", "0.30.6": "0.1.3"}.get(baseline)
        current_internal = (checkpoint is not None and
                            adapter.get("previous_version") == adapter.get("version") == checkpoint and
                            adapter.get("change") in {"unchanged", "dependency"} and
                            adapter.get("publish") is False and metadata.get("stage") == "internal")
        historical = (baseline == "0.20.0" and adapter.get("previous_version") == "0.1.1"
                      and (unchanged or dependency_release))
        require(current_internal or historical,
                "published adapter release history drift")
        package = table(read_toml(root / "crates/brynja-sanitization/Cargo.toml"), "package")
        require(package.get("name") == "brynja-sanitization" and
                package.get("version") == adapter.get("version"),
                "adapter release/manifest identity drift")


def archive_member(archive: tarfile.TarFile, suffix: str) -> bytes:
    matches = [member for member in archive.getmembers() if member.name.endswith(suffix)]
    require(len(matches) == 1, f"package archive must contain one {suffix}")
    extracted = archive.extractfile(matches[0])
    require(extracted is not None, f"cannot read package member {suffix}")
    return extracted.read()


def validate_archive(content: bytes) -> None:
    require(hashlib.sha256(content).hexdigest() == PACKAGE_SHA256,
            "sanitization package checksum mismatch")
    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            members = archive.getmembers()
            require(len(members) <= MAX_MEMBERS, "sanitization package has too many members")
            require(sum(member.size for member in members) <= MAX_UNCOMPRESSED,
                    "sanitization package expands beyond the review bound")
            names = [member.name for member in members]
            for name in names:
                path = PurePosixPath(name)
                require(not path.is_absolute() and ".." not in path.parts,
                        "sanitization package contains an unsafe path")
                require(path.parts and path.parts[0] == f"{PACKAGE}-{VERSION}",
                        "sanitization package root directory drift")
            require(not any(name.endswith("/build.rs") for name in names),
                    "sanitization package unexpectedly contains build.rs")
            manifest = tomllib.loads(archive_member(archive, "/Cargo.toml").decode("utf-8"))
            vcs = json.loads(archive_member(archive, "/.cargo_vcs_info.json"))
            selected_tcb = [
                f"src/owned.rs:{hashlib.sha256(archive_member(archive, '/src/owned.rs')).hexdigest()}",
                f"src/wipe_backend.rs:{hashlib.sha256(archive_member(archive, '/src/wipe_backend.rs')).hexdigest()}",
            ]
            require(all(not member.issym() and not member.islnk() for member in members),
                    "sanitization package contains a link")
    except (tarfile.TarError, UnicodeDecodeError, tomllib.TOMLDecodeError, json.JSONDecodeError) as error:
        raise AdmissionError(f"invalid sanitization package archive: {error}") from error

    package = table(manifest, "package")
    require(package.get("name") == PACKAGE and package.get("version") == VERSION,
            "package archive name or version mismatch")
    require(package.get("license") == "MIT OR Apache-2.0", "package license mismatch")
    require(package.get("rust-version") == "1.90", "package MSRV mismatch")
    require(package.get("edition") == "2021", "package edition mismatch")
    require(package.get("build") is False and "links" not in package,
            "package build or native-link boundary mismatch")
    require(vcs.get("git", {}).get("sha1") == SOURCE_COMMIT, "package source commit mismatch")
    require(selected_tcb == SELECTED_TCB_SHA256,
            "selected sanitization TCB bytes differ from the reviewed baseline")
    features = table(manifest, "features")
    require(features.get("default") == ["asm-compare"], "upstream default feature drift")
    dependencies = table(manifest, "dependencies")
    require(set(dependencies) == PROHIBITED_PACKAGES,
            "optional dependency inventory drift")
    require(all(value.get("optional") is True for value in dependencies.values()),
            "upstream dependency became mandatory")


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            final = urlparse(response.geturl())
            require(final.scheme == "https" and final.hostname in ALLOWED_HOSTS,
                    "crates.io request redirected outside the authority allowlist")
            content = response.read(MAX_DOWNLOAD + 1)
            require(len(content) <= MAX_DOWNLOAD, "crates.io response exceeds the review bound")
            return content
    except OSError as error:
        raise AdmissionError(f"cannot fetch {url}: {error}") from error


def validate_online() -> None:
    metadata = json.loads(fetch(f"https://crates.io/api/v1/crates/{PACKAGE}"))
    require(metadata.get("crate", {}).get("newest_version") == VERSION,
            "a newer sanitization release requires re-review")
    versions = {entry.get("num"): entry for entry in metadata.get("versions", [])}
    require(versions.get(VERSION, {}).get("checksum") == PACKAGE_SHA256,
            "crates.io sanitization checksum drift")
    validate_archive(fetch(f"https://crates.io/api/v1/crates/{PACKAGE}/{VERSION}/download"))


def validate(root: Path, package_archive: Path | None = None, online: bool = False) -> None:
    validate_record(root)
    validate_document(root)
    validate_production_state(root)
    validate_candidate(root)
    validate_release_state(root)
    if package_archive is not None:
        validate_archive(package_archive.read_bytes())
    if online:
        validate_online()
