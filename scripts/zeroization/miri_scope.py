#!/usr/bin/env python3
"""Select fail-closed Miri groups affected since the previous signed tag."""

from __future__ import annotations

import argparse
import subprocess
import re
import sys
from pathlib import Path
import scope_inputs
import scope_review_metadata
import scope_workspace
import scope_hmac


ROOT = Path(__file__).resolve().parents[2]
GROUPS = ("core", "sanitization", "md5", "sha1", "sha2", "sha3", "kmac", "tuplehash", "parallelhash", "legacy", "acceleration", "static_cpu", "hmac", "legacy_hmac")
FULL_EXACT = {
    "Cargo.lock",
    "Cargo.toml",
    "assurance/policy.toml",
    "assurance/zeroization-matrix.toml",
    "rust-toolchain.toml",
    "scripts/tag_gate.sh",
}
FULL_PREFIXES = ("scripts/zeroization/", ".cargo/")
BASE_SCRIPT_PREFIXES = tuple("scripts/" + category + "/" for category in (
    "repository", "release", "assurance", "ci", "standards", "pki", "protocols"))
GROUP_PREFIXES = {
    "legacy_hmac": ("crates/brynja-legacy-hmac/", "crates/brynja-legacy-hmac-std/",
                    "scripts/legacy-hmac/", "assurance/legacy-hmac-", "security/legacy-hmac/"),
    "hmac": ("crates/brynja-mac-hmac/", "scripts/hmac/", "assurance/hmac-"),
    "static_cpu": ("assurance/static-cpu-execution/", "assurance/hosted-cpu-execution/",
                   "assurance/cpu-admission-fixture/", "scripts/cpu/",
                   "security/cpu-", "security/acceleration-availability.toml",
                   "assurance/windows-enclave-probe/", "crates/brynja-strict/",
                   "crates/brynja-crypto-cpu/", "crates/brynja-crypto-cpu-std/"),
    "acceleration": ("assurance/acceleration-contract/",),
    "core": ("crates/brynja-core/", "scripts/foundations/", "scripts/constant-time/", "scripts/cryptography/"),
    "sanitization": (
        "assurance/sanitization-admission/",
        "crates/brynja-sanitization/",
        "scripts/sanitization/",
        "security/dependency-admissions/",
    ),
    "md5": ("crates/brynja-legacy-md5/", "crates/brynja-legacy-md5-std/", "crates/brynja-hash-core/", "assurance/md5-", "scripts/md5/", "security/md5-"),
    "sha1": ("crates/brynja-legacy-sha1/", "crates/brynja-legacy-sha1-std/", "crates/brynja-hash-core/", "assurance/sha1-", "scripts/sha1/", "security/sha1-"),
    "legacy": ("assurance/legacy-hash-", "scripts/legacy-hash/"),
    "sha2": (
        "assurance/general-sha512-t/",
        "assurance/general-sha512-t-cpu/",
        "assurance/hash-final-acceptance/",
        "assurance/sha2-",
        "assurance/sha256-",
        "assurance/sha512-batch/",
        "crates/brynja-hash-core/",
        "crates/brynja-hash-sha2/",
        "scripts/sha2/", "scripts/hash/",
    ),
    "sha3": (
        "assurance/hash-final-acceptance/", "assurance/sp800185-", "scripts/sp800185/",
        "assurance/cshake-",
        "assurance/sha3-",
        "assurance/keccak-batch/",
        "crates/brynja-hash-core/",
        "crates/brynja-hash-sha3/",
        "scripts/sha3/", "scripts/hash/",
    ),
    "kmac": (
        "assurance/kmac-",
        "crates/brynja-mac-kmac/",
        "scripts/kmac/",
    ),
    "tuplehash": (
        "assurance/tuplehash-",
        "crates/brynja-hash-tuple/",
        "scripts/tuplehash/",
    ),
    "parallelhash": (
        "assurance/parallelhash-",
        "crates/brynja-hash-parallel/",
        "crates/brynja-hash-parallel-std/",
        "scripts/parallelhash/",
    ),
}
DOWNSTREAM = {
    # SHA-2 now consumes operational CPU authorities. Recheck both sides of
    # this integration; SHA-3 still only has its separately tested candidates.
    "static_cpu": {"sha2", "sha3", "legacy_hmac"},
    "acceleration": set(),
    "core": {"sanitization", "md5", "sha1", "sha2", "sha3", "kmac", "tuplehash", "parallelhash", "legacy"},
    "sanitization": set(),
    "md5": {"legacy", "legacy_hmac"},
    "sha1": {"legacy", "legacy_hmac"},
    "legacy": set(),
    "sha2": {"hmac"},
    "sha3": {"kmac", "tuplehash", "parallelhash", "hmac"},
    "hmac": set(),
    "legacy_hmac": set(),
    "kmac": set(),
    "tuplehash": set(),
    "parallelhash": set(),
}


def windows_or_facade_driver(path: str) -> bool:
    # Assign an owner, never exempt execution. Generic cryptography helpers
    # retain their shared/core scope; unknown directories remain fail-closed.
    return (path.startswith(('scripts/cryptography/windows_',
                             'scripts/cryptography/test-windows-',
                             'scripts/cryptography/check-windows-')) or
            path in {'scripts/cryptography/strict_facade_package.py',
                     'scripts/cryptography/test-strict-facade-examples.py'})


class MiriScopeError(RuntimeError):
    """The focused Miri boundary cannot be selected safely."""


def normalized(path: str) -> str | None:
    value = path.replace("\\", "/")
    if not value or value.startswith("/") or ".." in Path(value).parts:
        return None
    return value


def select(paths: list[str], *, downstream=None) -> tuple[bool, tuple[str, ...]]:
    selected: set[str] = set()
    for raw in paths:
        path = normalized(raw)
        if path is None:
            return True, GROUPS
        if path in FULL_EXACT or path.startswith(FULL_PREFIXES):
            return True, GROUPS
        if path.startswith('scripts/hmac/hmac_'):
            # Legacy compiler checkers import the modern HMAC proof helpers.
            # This is a verifier dependency, NOT a modern-algorithm dependency.
            selected.add('legacy_hmac')
        if path in {'scripts/cryptography/legacy_hmac_owner_contract.py',
                    'scripts/cryptography/legacy_hmac_owner_tests.py'}:
            selected.add('legacy_hmac')
            continue
        if path.startswith(("crates/brynja-crypto-cpu-std/src/strict_hmac/",
                            "crates/brynja-crypto-cpu-std/src/macos_resident/hmac/")) or path in {"crates/brynja-crypto-cpu-std/src/execution/hmac.rs",
                    "crates/brynja-crypto-cpu-std/tests/hmac.rs",
                    "crates/brynja-crypto/src/hmac.rs", "crates/brynja-strict/src/hmac.rs",
                    "crates/brynja-strict/src/hmac_tests.rs"}:
            selected.add("hmac")
            continue
        if windows_or_facade_driver(path):
            selected.add('static_cpu')
            continue
        for group, prefixes in GROUP_PREFIXES.items():
            if path.startswith(prefixes):
                selected.add(group)
        if (path.endswith(('.py', '.sh')) and not path.startswith(BASE_SCRIPT_PREFIXES)
                and path != 'scripts/checks.sh'
                and not any(path.startswith(p) for ps in GROUP_PREFIXES.values() for p in ps)):
            return True, GROUPS
        if path.endswith(('.rs', '.c', '.cc', '.cpp', '.h', '.hpp', '.s', '.S', '.asm', 'Cargo.toml')) and not any(
            path.startswith(prefix) for prefixes in GROUP_PREFIXES.values() for prefix in prefixes
        ):
            return True, GROUPS

    return False, closure(selected, downstream=downstream)


def closure(selected: set[str], *, downstream=None) -> tuple[str, ...]:
    downstream = DOWNSTREAM if downstream is None else downstream
    selected = set(selected)
    pending = list(selected)
    while pending:
        group = pending.pop()
        for dependent in downstream[group] - selected:
            selected.add(dependent)
            pending.append(dependent)
    return tuple(group for group in GROUPS if group in selected)


def select_repository(
    base: str, root: Path = ROOT, *, issues: list[str] | None = None, downstream=None,
    verified_base: bool = False, include_miri_tasks: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Semantic metadata classification; unknown or malformed inputs fail closed."""
    try:
        if verified_base:
            # Only the receipt importer supplies this after validating a complete
            # successful snapshot. CLI --base still requires a signed tag.
            if not re.fullmatch(r'[a-f0-9]{40}', base):
                raise ValueError('invalid verified baseline commit')
        else:
            if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?', base):
                raise ValueError('invalid baseline tag')
            scope_inputs.git(root, 'verify-tag', base)
        scope_inputs.git(root, 'merge-base', '--is-ancestor', base, 'HEAD')
        contract_locks = scope_inputs.snapshot(root, base, 'assurance/acceleration-contract/Cargo.lock')
        contract_manifests = scope_inputs.snapshot(root, base, 'assurance/acceleration-contract/Cargo.toml')
        for lock, manifest in zip(contract_locks, contract_manifests):
            if lock is not None or manifest is not None:
                scope_inputs.isolated_contract(lock, manifest)
        readme_paths = ('assurance/crate-readmes/Cargo.toml', 'assurance/crate-readmes/Cargo.lock',
                        'assurance/crate-readmes/src/lib.rs')
        readme_inputs = [scope_inputs.snapshot(root, base, path) for path in (*readme_paths, 'Cargo.lock')]
        for values in zip(*readme_inputs):
            scope_inputs.readme_fixture(*values)
        paths = scope_inputs.git(root, 'diff', '--name-only', '-z', '--no-renames', base).split(b'\0')
        paths += scope_inputs.git(root, 'ls-files', '--others', '--exclude-standard', '-z').split(b'\0')
        affected: set[str] = set()
        retained = []
        orchestration = {
            # Tests of the compiler checker, not runtime or Miri input. These
            # and the actual compiler gate are mandatory baseline commands.
            'scripts/cryptography/test-secret-owner-compiler.py',
            # Documentation assertions only. check-static-execution --policy-only
            # is a mandatory baseline command and runs these semantic regressions;
            # changing a displayed unsafe-module count is not a memory campaign.
            'scripts/cpu/static_execution_docs.py',
            'security/release-signers',
            'scripts/zeroization/miri_scope.py', 'scripts/zeroization/scope_inputs.py',
            'scripts/zeroization/test-miri-scope.py', 'scripts/zeroization/test-scope-inputs.py',
            'scripts/zeroization/scope_review_metadata.py',
            'scripts/zeroization/scope_workspace.py',
            'scripts/zeroization/scope_hmac.py',
            'scripts/zeroization/hmac_scope_tests.py',
            'scripts/zeroization/review_metadata_tests.py',
            'scripts/zeroization/check-tag-miri.sh', 'scripts/tag_gate.sh',
            'scripts/zeroization/check-zeroization-sanitizer.sh',
            # These inspect evidence configuration, not the executed memory
            # checker or its command catalog. Repository regressions always run.
            'scripts/zeroization/zeroization_evidence.py',
            'scripts/zeroization/check-zeroization-evidence.py',
            'scripts/zeroization/test-zeroization-evidence.py',
            'scripts/constant-time/constant_time_evidence.py',
            'scripts/constant-time/check-constant-time-evidence.py',
            'scripts/constant-time/test-constant-time-evidence.py',
        }
        # Diagnostics are part of the approved detached plan. Stable traversal
        # must select the same first failure in every Python process, including
        # when several changed fixtures independently require full coverage.
        for encoded in sorted(set(paths) - {b''}):
            path = encoded.decode('utf-8')
            if normalized(path) != path:
                raise ValueError('noncanonical change path')
            if path.endswith('.md'):
                continue
            if path in readme_paths:
                continue  # Entire data-only wrapper and graph validated above.
            before, after = scope_inputs.snapshot(root, base, path)
            if scope_review_metadata.metadata_only(root, base, path, before, after):
                continue
            if not include_miri_tasks and path in {
                'scripts/zeroization/miri_tasks.py',
                'scripts/zeroization/miri_cases.py',
                'scripts/zeroization/run-miri-task.py',
            }:
                # These execute only Miri. Its independent selection below the
                # release planner retains the conservative full fallback.
                # Never exempt the directory, shared driver, or Rust tests.
                continue
            if scope_hmac.integration_only(path, before, after):
                affected.add('hmac')
            elif path == 'scripts/cryptography/api_profile_contracts.py':
                if scope_inputs.mir_spans_only(before, after):
                    continue
                added = scope_inputs.added_review_sources(before, after)
                retained.extend([path] if added is None else sorted(added))
            elif path in {'scripts/sha2/sha2_public_api.py', 'scripts/sha3/sha3_public_api.py',
                        'scripts/sp800185/portable_acceptance.py'}:
                manifests = scope_inputs.snapshot(root, base, 'crates/brynja/Cargo.toml')
                versions = [scope_inputs.document(m)['package']['version'] for m in manifests]
                if not scope_inputs.facade_pin_only(before, after, *versions):
                    retained.append(path)
            elif path in {'scripts/sha2/sha256_public_api.py', 'scripts/sha2/sha2_reviewed_hashes.py',
                          'scripts/tuplehash/tuplehash_reviewed_hashes.py',
                          'scripts/kmac/kmac_reviewed_hashes.py',
                          'scripts/parallelhash/parallelhash_reviewed_hashes.py'} and scope_inputs.python_bindings_only(before, after):
                continue
            elif path.endswith('Cargo.lock'):
                if path == 'assurance/parallelhash-differential/Cargo.lock':
                    # This oracle newly imports existing CPU packages. Those
                    # additional lock rows are not changes to the CPU sources.
                    # Check both snapshots against their corresponding real
                    # workspace graph; graph/source changes there are still
                    # classified independently, including external pin drift.
                    manifests = scope_inputs.snapshot(root, base, path[:-4] + 'toml')
                    workspaces = scope_inputs.snapshot(root, base, 'Cargo.lock')
                    for lock, manifest, workspace in zip((before, after), manifests, workspaces):
                        if lock is not None or manifest is not None:
                            if scope_inputs.document(manifest)['package']['name'] != 'brynja-parallelhash-differential-fixture':
                                raise ValueError('ParallelHash oracle identity changed')
                            scope_inputs.fixture_lock(lock, workspace, manifest)
                    retained.append(path)
                elif (before is None or after is None) and path != 'Cargo.lock':
                    # Added/removed fixture locks must be a subset of the
                    # corresponding workspace lock; they cannot conceal a pin.
                    index = 1 if after is not None else 0
                    data = after if after is not None else before
                    workspace = scope_inputs.snapshot(root, base, 'Cargo.lock')[index]
                    manifest = scope_inputs.snapshot(root, base, path[:-4] + 'toml')[index]
                    consumer = None
                    if path == 'assurance/legacy-hash-final/Cargo.lock':
                        consumer = tuple(scope_inputs.snapshot(root, base, p)[index] for p in (
                            'assurance/legacy-hash-public-api/current/Cargo.lock',
                            'assurance/legacy-hash-public-api/current/Cargo.toml'))
                    elif path in {'assurance/sha2-execution/Cargo.lock', 'assurance/sha2-hardened-execution/Cargo.lock'}:
                        consumer = tuple(scope_inputs.snapshot(root, base, p)[index] for p in (
                            'assurance/general-sha512-t/Cargo.lock',
                            'assurance/general-sha512-t/Cargo.toml'))
                    scope_inputs.fixture_lock(data, workspace, manifest, consumer)
                    if not any(path.startswith(p) for ps in GROUP_PREFIXES.values() for p in ps):
                        raise ValueError('unclassified fixture lock')
                    retained.append(path)
                else:
                    affected |= scope_inputs.lock_groups(before, after)
            elif path.endswith('Cargo.toml') and before is not None and after is not None and scope_inputs.version_only(before, after):
                continue
            elif path == 'Cargo.toml':
                for consumer in scope_workspace.consumer_paths(root, base, before, after):
                    left, right = scope_inputs.snapshot(root, base, consumer)
                    if (scope_hmac.workspace_only(before, after)
                            and scope_hmac.manifest_only(consumer, left, right)):
                        affected.add('hmac')
                    else:
                        retained.append(consumer)
            elif path == 'scripts/zeroization/check-zeroization-miri.sh':
                affected |= scope_inputs.runner_groups(before, after)
            elif path == 'assurance/policy.toml' and scope_inputs.verifier_only(before, after):
                continue
            elif path == 'assurance/zeroization-matrix.toml' and scope_inputs.matrix_verifier_only(before, after):
                continue
            elif path in {'assurance/zeroization-matrix.toml', 'assurance/constant-time-matrix.toml'} and scope_inputs.matrix_compilers_only(before, after):
                continue  # Release planner retains the full compiler-matrix phase.
            elif (path.endswith(('-reviewed.toml', '-hashes.toml')) or path == 'scripts/sha1/reviewed.toml') and before is not None and after is not None and scope_inputs.hash_binding_only(before, after):
                continue
            elif path.endswith('-reviewed.json') and before is not None and after is not None and scope_inputs.json_hash_binding_only(before, after):
                continue
            elif path in orchestration:
                # Coverage orchestration has mandatory structural and execution
                # regressions; it is not itself a cryptographic implementation.
                continue
            elif path.endswith('.md'):
                continue
            else:
                retained.append(path)
        full, groups = select(retained, downstream=downstream)
        if full:
            if issues is not None:
                issues.extend(f"broad or unclassified input: {p}" for p in retained if select([p])[0])
            return True, GROUPS
        affected.update(groups)
        return False, closure(affected, downstream=downstream)
    except (OSError, ValueError, SyntaxError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        if issues is not None:
            issues.append(str(error))
        print(f'Miri scope requires full coverage: {error}', file=sys.stderr)
        return True, GROUPS


def validate_repository() -> None:
    runner = (ROOT / "scripts/zeroization/check-zeroization-miri.sh").read_text()
    tag_runner = (ROOT / "scripts/zeroization/check-tag-miri.sh").read_text()
    tag_gate = (ROOT / "scripts/tag_gate.sh").read_text()
    literal = "all_groups=(" + " ".join(GROUPS) + ")"
    if runner.count(literal) != 1:
        raise MiriScopeError("Miri runner group inventory drifted")
    for group in GROUPS:
        for profile in ("quick", "full"):
            if runner.count(f"{profile}_{group}()") != 1:
                raise MiriScopeError(f"missing {profile} Miri group: {group}")
    if tag_gate.count('scripts/zeroization/check-tag-miri.sh "$stage"') != 1:
        raise MiriScopeError("tag gate focused-Miri binding drifted")
    if tag_runner.count('exec python3 scripts/release/run-verification.py miri') != 1:
        raise MiriScopeError("tag Miri runner lost the approval-aware planner")
    if tag_gate.count('python3 scripts/release/run-verification.py plan --check') != 1:
        raise MiriScopeError("tag gate lost pre-execution scope approval")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        validate_repository()
        print("Miri scope policy: PASS")
        return 0
    if not args.base:
        parser.error("--base is required unless --check is used")
    validate_repository()
    full, groups = select_repository(args.base)
    print("full" if full else " ".join(groups))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
