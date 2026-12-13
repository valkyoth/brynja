#!/usr/bin/env python3
"""Validate release-plan structure and synchronization with the version plan."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import acceleration_plan
import catalogue_plan
import expansion_plan
import roadmap_schedule
from checkpoint_policy import is_checkpoint

VERSION = r"(?:0\.[0-9]+\.[0-9]+|1\.0\.0(?:-rc\.[0-9]+)?)"
HEADING = re.compile(rf"^### (v{VERSION}) - (.+)$", re.MULTILINE)
VERSION_ROW = re.compile(
    rf"^\| `({VERSION})` \| ([^|]+) \| (.+) \|$",
    re.MULTILINE,
)
FIELDS = (
    "Status:",
    "Plan scope:",
    "Goal:",
    "Deliverables:",
    "Verification:",
    "Exit criteria:",
)

# Public-operation closure is required before executable downstream use.
API_CLOSURE_EDGES = (
    ("v0.27.5", "v0.27.6"),
    ("v0.27.5", "v0.27.7"),
    ("v0.34.6", "v0.49.0"),
    ("v0.34.6", "v0.87.2"),
    ("v0.34.6", "v0.113.0"),
    ("v0.34.6", "v0.34.7"),
    ("v0.34.7", "v0.34.8"),
    ("v0.34.8", "v0.34.9"),
    ("v0.34.9", "v0.34.10"),
    ("v0.34.10", "v0.35.0"),
    ("v0.35.0", "v0.35.1"),
    ("v0.35.1", "v0.35.2"),
    ("v0.26.1", "v0.35.3"),
    ("v0.35.2", "v0.35.3"),
    ("v0.35.3", "v0.45.0"),
    ("v0.35.2", "v0.36.0"),
    ("v0.36.4", "v0.37.0"),
    ("v0.36.4", "v0.38.0"),
    ("v0.36.4", "v0.39.0"),
    ("v0.36.4", "v0.40.0"),
    ("v0.37.4", "v0.40.7"),
    ("v0.38.6", "v0.40.7"),
    ("v0.39.5", "v0.40.7"),
    ("v0.39.5", "v0.472.0"),
    ("v0.36.4", "v0.41.0"),
    ("v0.41.5", "v0.42.0"),
    ("v0.40.7", "v0.42.4"),
    ("v0.42.6", "v0.43.0"),
    ("v0.42.6", "v0.44.0"),
    ("v0.43.5", "v0.44.5"),
    ("v0.44.5", "v0.45.0"),
    ("v0.35.2", "v0.473.1"),
    ("v0.34.10", "v0.473.1"),
    ("v0.34.10", "v0.474.2"),
    ("v0.59.6", "v0.101.0"),
    ("v0.60.1", "v0.196.1"),
    ("v0.99.2", "v0.100.0"),
    ("v0.100.7", "v0.101.0"),
    ("v0.151.1", "v0.152.0"),
    ("v0.173.4", "v0.176.1"),
    ("v0.176.2", "v0.176.3"),
    ("v0.176.3", "v0.177.0"),
    ("v0.226.3", "v0.228.0"),
    ("v0.227.1", "v0.231.0"),
    ("v0.245.2", "v0.247.2"),
    ("v0.501.1", "v0.502.0"),
)

API_SCOPE_CONTRACTS = {
    "v0.27.0": ("ephemeral schedule by default", "optional caller-owned cached schedule",
               "cleared on clear/Drop"),
    "v0.27.2": ("compiler/target/profile qualification", "final-linked/LTO",
               "fixed-versus-random timing", "AESAVS Monte Carlo and multiblock"),
    "v0.27.3": ("emitted-code", "fixed-versus-random timing", "AESAVS acceptance",
               "every admitted backend", "named native configuration"),
    "v0.27.4": ("emitted-code", "fixed-versus-random timing", "AESAVS acceptance",
               "every admitted bundle", "not native qualification"),
    "v0.27.5": ("qualification matrix", "AESAVS campaigns",
               "physical-protection residuals", "no mandatory HSM",
               "unresolved accelerated timing as an owner-accepted limitation rather than completed qualification"),
    "v0.27.6": ("dependency-free", "AES-128", "AES-192", "AES-256",
               "distinct typed bindings", "exact key-width validation",
               "no software fallback", "no_std", "independent feature gates",
               "Application-owned adapters", "no device client, native FFI or OpenBao integration",
               "no hardware support claim"),
    "v0.27.7": ("unfinished AES fault-integrity experiment",
               "outside published crate source", "research-only tests",
               "no public API", "no fault-resistance claim",
               "not make completion of this research a prerequisite for GHASH"),
    "v0.34.0": ("brynja-encoding-der", "compatibility re-exports"),
    "v0.34.6": ("encode/decode", "independent encodings", "hardened"),
    "v0.34.7": ("brynja-encoding-ber", "indefinite constructed framing", "without relaxing strict DER"),
    "v0.34.8": ("full BER value and schema inventory", "exact received bytes"),
    "v0.34.9": ("entire type/schema inventory", "indefinite streaming output", "hardened secret-output"),
    "v0.34.10": ("standalone BER encode/decode", "independent interoperability", "strict DER isolation", "without implying CER"),
    "v0.35.0": ("brynja-encoding-cer", "strict X.690 CER decoding", "1000-octet segmentation", "SET ordering for untagged CHOICE"),
    "v0.35.1": ("paired CER encoding", "canonical fragmentation", "bounded streaming", "hardened secret-output"),
    "v0.35.2": ("standalone CER encode/decode", "independent interoperability", "no_std", "joint DER/BER/CER"),
    "v0.35.3": ("HKDF-SHA3-224", "HKDF-SHA3-256", "HKDF-SHA3-384", "HKDF-SHA3-512", "SHA-2 byte compatibility", "explicit SHA3-256", "no implicit hash or protocol-suite changes"),
    "v0.36.0": ("brynja-encoding-asn1-schema", "no_std", "X.680–X.683"),
    "v0.36.4": ("DER, BER and CER APIs", "not a universal tag dispatcher"),
    "v0.37.3": ("brynja-encoding-oer", "BASIC-OER", "CANONICAL-OER"),
    "v0.38.4": ("X.695 registration", "precedence"),
    "v0.38.5": ("BASIC-PER", "CANONICAL-PER", "ALIGNED and UNALIGNED"),
    "v0.39.0": ("brynja-encoding-json", "exact number lexemes"),
    "v0.39.5": ("brynja-encoding-jer", "never a canonical JER claim"),
    "v0.40.0": ("brynja-encoding-xml", "namespace contexts"),
    "v0.40.2": ("BASIC-XER", "both directions"),
    "v0.40.4": ("CANONICAL-XER", "reading and emission"),
    "v0.40.5": ("brynja-encoding-xer", "EXTENDED-XER", "mixed content"),
    "v0.41.3": ("X.681", "X.682", "X.683"),
    "v0.42.5": ("deterministic no_std Rust", "paired codec bindings"),
    "v0.42.6": ("brynja-asn1-compiler", "X.680–X.683", "CLI and library"),
    "v0.43.0": ("brynja-encoding-ecn", "encoding definition modules", "encoding link modules"),
    "v0.43.5": ("X.692", "runtime separately"),
    "v0.44.3": ("brynja-asn1-xsd", "X.694", "EXTENDED-XER", "shared compiler"),
    "v0.44.5": ("ISO/IEC 8824 and 8825", "ECN and XSD mapping"),
    "v0.472.1": ("existing v0.39.5", "brynja-encoding-json"),
    "v0.473.1": ("v0.34.10 brynja-encoding-ber", "v0.35.2 brynja-encoding-cer", "strict DER subobject rules"),
    "v0.474.2": ("v0.34.10 brynja-encoding-ber streaming API",),
    "v0.59.5": ("signing and verification", "DER"),
    "v0.60.0": ("static", "single-use ephemeral", "protocol-domain"),
    "v0.99.2": ("encode/decode", "typed-secret", "brynja-encoding-pem", "opt-in `pem`"),
    "v0.472.5": ("brynja-encoding-cbor", "opt-in `cbor`", "without the JSON crate"),
    "v0.100.7": ("import/export", "independent-tool"),
    "v0.114.0": ("non-executable", "v0.176.1"),
    "v0.114.2": ("without executing unavailable", "v0.176.2"),
    "v0.151.0": ("parsing and encoding", "received-byte"),
    "v0.226.1": ("secret-bearing unkeyed BLAKE2b", "typed secret"),
    "v0.228.0": ("v0.226.3 BLAKE2b", "H-prime"),
    "v0.231.0": ("v0.227.1 AES-CMAC", "seal/open"),
    "v0.245.2": ("export", "typed-secret unprotected", "import"),
    "v0.207.0": ("scheduled before this stop", "unchecked cryptographic internals", "reviewed public hash"),
    "v0.501.1": ("public package", "complete safe operation directions"),
}


# Detailed acceptance requirements must survive edits to the expanded plan too.
AES_ACCEPTANCE_CONTRACTS = {
    "v0.27.0": ("568 NIST block KATs", "4096 independent differential cases",
               "AESAVS Monte Carlo and multiblock campaigns are explicitly assigned to v0.27.2",
               "not required or claimed completed by this development milestone",
               "stronger fixed-versus-random timing are assigned to v0.27.2"),
    "v0.27.2": ("x86_64 and AArch64", "final-linked/LTO", "copies/spills",
               "cached and operation-local schedules", "Predeclare sample counts",
               "no retries-to-pass", "not proof of constant time or power/EM resistance",
               "AESAVS Monte Carlo and multiblock", "missing evidence remains unfinished"),
    "v0.27.3": ("every admitted backend", "fixed-versus-random timing",
               "cached and operation-local schedules", "final-linked/LTO",
               "no retries-to-pass", "AESAVS Monte Carlo and multiblock"),
    "v0.27.4": ("each admitted RISC-V bundle", "fixed-versus-random timing",
               "cached and operation-local schedules", "final-linked/LTO",
               "no retries-to-pass", "AESAVS Monte Carlo and multiblock",
               "unavailable hardware leaves the backend unadmitted"),
    "v0.27.5": ("qualification matrix", "fixed-versus-random timing",
               "final-linked/LTO", "no retries-to-pass", "AESAVS Monte Carlo and multiblock",
               "Preserve scoped reuse", "HSM use remains optional",
               "Retain inconclusive accelerated timing as unresolved, not a pass",
               "no new timing experiment is required to close usability acceptance",
               "historical records are not current-build qualification",
               "RISC-V remains evidence-only and unadmitted",
               "no waiver for a newly demonstrated defect"),
    "v0.27.6": ("rejected-before-execution outcome",
               "quarantine for uncertain outcomes, malformed output and panics",
               "explicit and bounded, never automatic after uncertainty",
               "Thread traits must reflect backend/session restrictions"),
    "v0.27.7": ("Review the bounded fault model before implementation",
               "Obtain explicit owner/reviewer acceptance before implementation",
               "safe-error/SIFA outcome leakage, failure-stage timing and increased passive exposure",
               "global key retirement and fresh-key rotation",
               "Each of two independent destination readback paths must fully check both domain results",
               "persistent domain-local constant sites",
               "Domain-local constant faults use output integrity, not per-use constant attestation",
               "persistent correct-output filtering remains an outcome-leakage residual",
               "uniform peer-visible failure responses and no alarm retry",
               "unsupported configurations must fail admission",
               "Identical repeated encryption is not sufficient",
               "comparison bypass", "without secret-dependent timing",
               "permanently disable", "No implicit retry or reset",
               "HSM use remains optional", "check/control flow",
               "persistent faults", "returned errors and panics alone do not count",
               "every modeled fault is detected or cannot alter the correct result",
               "independent pentest/retest", "software injection alone is not physical qualification",
               "retain this milestone as unfinished"),
}


def validate_aes_acceptance(version: str, section: str) -> None:
    # A matching summary scope must not mask removal of the detailed criteria.
    normalized = " ".join(section.partition("Deliverables:")[2].split())
    for requirement in AES_ACCEPTANCE_CONTRACTS.get(version, ()):
        if requirement not in normalized:
            raise ValueError(f"{version} lost AES acceptance requirement: {requirement}")


def validate_api_closure(entries: list[tuple[str, str, str]]) -> None:
    positions = {version: index for index, (version, _, _) in enumerate(entries)}
    scopes = {version: scope for version, _, scope in entries}
    for prerequisite, consumer in API_CLOSURE_EDGES:
        if prerequisite not in positions or consumer not in positions:
            raise ValueError("public API closure references a missing milestone")
        if positions[prerequisite] >= positions[consumer]:
            raise ValueError(f"{consumer} precedes public API prerequisite {prerequisite}")
    for version, tokens in API_SCOPE_CONTRACTS.items():
        if any(token not in scopes.get(version, "") for token in tokens):
            raise ValueError(f"{version} lost its public API operation-direction contract")

INTERNAL_EXIT = (
    "`{version} development milestone reached. Commit the verified scope, "
    "obtain green GitHub and CodeQL, then create the signed tag without a "
    "scheduled pentest or crates.io publication unless an exceptional "
    "trigger applies.`"
)
CHECKPOINT_EXIT = (
    "`{version} scheduled release checkpoint reached. Pentest all changes "
    "after the previous public tag through this candidate, commit the PASS "
    "report, obtain green GitHub and CodeQL, then create the signed tag and "
    "publish the selected crates.`"
)
HISTORICAL_EXIT = (
    "`{version} implementation stop reached. Run pentest for this release "
    "candidate and commit the updated report.`"
)
SCOPED_CHECKPOINT_EXIT = (
    "`{version} scheduled release checkpoint reached. Pentest the changed component "
    "and necessary integrations, commit the scoped PASS disposition, complete the "
    "finite final checks, obtain green GitHub and CodeQL, then tag and publish the "
    "same candidate without rerunning verification.`"
)
SCOPED_INTERNAL_EXIT = (
    "`{version} development milestone reached. Obtain a green scoped pentest/retest, "
    "complete the finite final release gate, push the candidate and obtain green "
    "GitHub and CodeQL, then create the signed tag. This development milestone "
    "is not a scheduled crates.io publication.`"
)
DEFERRED_RESEARCH_EXIT = (
    "`v0.27.7 research archived unfinished. No tag or crates.io publication; "
    "GHASH and later core work proceed independently.`"
)


def expected_versions() -> list[str]:
    return roadmap_schedule.expected_versions()


def is_scheduled_checkpoint(version: str) -> bool:
    """Classify public checkpoints after the historical v0.10.0 boundary."""
    return is_checkpoint(version.removeprefix("v"))


def expected_exit(version: str) -> str:
    # Migrate the prepared development milestone without rewriting historical
    # exits or the unopened roadmap. The general scoped-release policy applies
    # to future candidates when their detailed plans are prepared as well.
    if version == "v0.26.0":
        return SCOPED_INTERNAL_EXIT.format(version=version)
    if version == "v0.27.7":
        return DEFERRED_RESEARCH_EXIT
    if version.startswith("v1.") or version.removeprefix("v").split(".")[1] in {
        str(number) for number in range(1, 11)
    }:
        return HISTORICAL_EXIT.format(version=version)
    template = CHECKPOINT_EXIT if is_scheduled_checkpoint(version) else INTERNAL_EXIT
    if is_scheduled_checkpoint(version) and tuple(map(int, version.removeprefix('v').split('.'))) >= (0, 25, 3):
        template = SCOPED_CHECKPOINT_EXIT
    return template.format(version=version)


def version_entries(path: Path) -> list[tuple[str, str, str]]:
    text = path.read_text(encoding="utf-8")
    rows = [
        (f"v{match.group(1)}", match.group(2).strip(), match.group(3))
        for match in VERSION_ROW.finditer(text)
    ]
    versions = [version for version, _title, _scope in rows]
    if versions != expected_versions():
        raise ValueError("version plan is missing, duplicating, or reordering modern releases")
    return rows


def field_offset(section: str, field: str, version: str) -> int:
    matches = list(re.finditer(rf"^{re.escape(field)}", section, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"{version} must contain exactly one {field}")
    return matches[0].start()


def bullet_count(section: str, start: str, end: str) -> int:
    body = section.split(start, 1)[1].split(end, 1)[0]
    return sum(line.startswith("- ") for line in body.splitlines())


def has_concrete_detail(section: str, start: str, end: str) -> bool:
    """Accept three classes or one dense, explicitly scoped checklist item."""
    body = section.split(start, 1)[1].split(end, 1)[0]
    bullets = [line[2:].strip() for line in body.splitlines() if line.startswith("- ")]
    return len(bullets) >= 3 or (len(bullets) >= 1 and sum(map(len, bullets)) >= 70)


def validate(release_path: Path, version_path: Path) -> None:
    entries = version_entries(version_path)
    validate_api_closure(entries)
    catalogue_plan.validate(entries)
    expansion_plan.validate(entries)
    roadmap_schedule.validate(entries)
    text = release_path.read_text(encoding="utf-8")
    acceleration_plan.validate(entries, text, version_path.read_text(encoding="utf-8"))
    matches = list(HEADING.finditer(text))
    versions = [match.group(1) for match in matches]
    expected = [version for version, _title, _scope in entries]

    if versions != expected:
        raise ValueError(
            "release plan versions differ from VERSION_PLAN.md "
            f"(expected {len(expected)} ordered sections, found {len(matches)})"
        )
    if len(versions) != len(set(versions)):
        raise ValueError("duplicate release versions")

    for index, (match, (version, planned_title, scope)) in enumerate(
        zip(matches, entries, strict=True)
    ):
        title = match.group(2).strip()
        if title != planned_title:
            raise ValueError(f"{version} title differs from VERSION_PLAN.md")
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        section = text[match.end():end]
        validate_aes_acceptance(version, section)

        offsets = [field_offset(section, field, version) for field in FIELDS]
        if offsets != sorted(offsets):
            raise ValueError(f"{version} milestone fields are out of order")

        expected_scope = f"Plan scope: {scope}"
        scope_lines = [
            line for line in section.splitlines() if line.startswith("Plan scope:")
        ]
        if scope_lines != [expected_scope]:
            raise ValueError(f"{version} Plan scope differs from VERSION_PLAN.md")

        status_lines = [line for line in section.splitlines() if line.startswith("Status:")]
        if status_lines[0] not in (
            "Status: planned",
            "Status: in progress",
            "Status: awaiting pentest",
            "Status: awaiting green CI",
            "Status: released",
        ) and not (version == "v0.27.7" and status_lines[0] ==
                   "Status: deferred research; no release or tag planned"):
            raise ValueError(f"{version} has an unsupported status")

        if not has_concrete_detail(section, "Deliverables:", "Verification:"):
            raise ValueError(
                f"{version} requires three concrete deliverables or one detailed checklist"
            )
        if not has_concrete_detail(section, "Verification:", "Exit criteria:"):
            raise ValueError(
                f"{version} requires three verification classes or one detailed checklist"
            )
        exit_body = section.split("Exit criteria:", 1)[1]
        if sum(line.startswith("- ") for line in exit_body.splitlines()) < 2:
            raise ValueError(f"{version} requires evidence and cadence exit criteria")

        exit_text = expected_exit(version)
        if section.count(exit_text) != 1:
            release_class = (
                "scheduled checkpoint"
                if is_scheduled_checkpoint(version)
                else "development milestone"
            )
            raise ValueError(f"{version} is missing its exact {release_class} exit")

    checkpoints = sum(is_scheduled_checkpoint(version) for version in versions)
    print(
        f"release and version plans have {len(matches)} ordered, "
        f"scope-locked sections: {checkpoints} public checkpoints and "
        f"{len(matches) - checkpoints} internal plan slots (including deferred research)"
    )


def main() -> int:
    release_path = (
        Path(sys.argv[1]) if len(sys.argv) >= 2 else Path("docs/RELEASE_PLAN.md")
    )
    version_path = (
        Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("docs/VERSION_PLAN.md")
    )
    try:
        validate(release_path, version_path)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
