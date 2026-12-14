#!/usr/bin/env python3
"""Positive and broken fixtures for v0.3.5 residual closure."""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
import requirements_closure as closure  # noqa: E402
import requirements_domain as domain  # noqa: E402
import requirements_lib as lib  # noqa: E402
import requirements_residual as residual  # noqa: E402
import requirements_test_support as support  # noqa: E402
import requirements_transport as transport  # noqa: E402
import standards_lib as standards  # noqa: E402
import surface_lib as surfaces  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "check_requirements",
    Path(__file__).with_name("check-requirements.py"),
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load requirement checker")
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)
assert_fails = support.assert_fails


def inputs(register: dict | None = None) -> tuple:
    ledger = lib.read_json(standards.LEDGER)
    modified_register = register is not None
    register = register or lib.read_json(surfaces.REGISTER)
    versions = checker.roadmap_versions()
    if modified_register:
        matrix = lib.read_json(lib.MATRIX)["requirements"]
        foundation_ids = {
            item["id"] for item in lib.read_json(lib.POLICY)["requirements"]
        }
        foundation = [
            item for item in matrix if item["id"] in foundation_ids
        ]
        existing = [
            item
            for item in matrix
            if item.get("profile") != "optional-legacy-residual"
        ]
        return (
            ledger,
            register,
            versions,
            foundation,
            lib.read_json(lib.DOMAIN_COVERAGE),
            lib.read_json(lib.TRANSPORT_COVERAGE),
            existing,
        )
    foundation_matrix, _indexes = checker.build_matrix(
        previous=False, include_domains=False
    )
    foundation = foundation_matrix["requirements"]
    domain_requirements, domain_coverage, _digest = domain.build(
        ledger, register, versions
    )
    transport_requirements, transport_coverage, _digest = transport.build(
        ledger, register, versions
    )
    existing = foundation + domain_requirements + transport_requirements
    return (
        ledger,
        register,
        versions,
        foundation,
        domain_coverage,
        transport_coverage,
        existing,
    )


def residual_build(
    policy: dict | None = None,
    register: dict | None = None,
    section_policy: dict | None = None,
) -> tuple:
    return residual.build(
        *inputs(register),
        policy=policy,
        section_policy=section_policy,
    )


def closure_build(
    claims: dict | None = None,
    matrix: dict | None = None,
) -> dict:
    foundation_ids = {
        item["id"] for item in lib.read_json(lib.POLICY)["requirements"]
    }
    return closure.build(
        lib.read_json(standards.LEDGER),
        lib.read_json(surfaces.REGISTER),
        matrix or lib.read_json(lib.MATRIX),
        lib.read_json(lib.DOMAIN_COVERAGE),
        lib.read_json(lib.TRANSPORT_COVERAGE),
        lib.read_json(lib.RESIDUAL_COVERAGE),
        foundation_ids,
        claims=claims,
    )


def test_current_residual_repository() -> None:
    requirements, coverage, _digest = residual_build()
    assert len(requirements) == 51
    assert coverage["authority_count"] == 33
    assert coverage["normative_section_count"] == 182
    assert coverage["mapped_normative_section_count"] == 165
    assert coverage["surface_count"] == 806
    requirement_map = {item["id"]: item for item in requirements}
    assert all(
        item["id"] in requirement_map[item["requirement_id"]]["decision_ids"]
        for item in coverage["surfaces"]
    )
    assert standards.json_bytes(coverage) == lib.RESIDUAL_COVERAGE.read_bytes()


def test_october_registry_refresh_does_not_admit_provisional_protocols() -> None:
    rows = {row['id']: row for row in lib.read_json(surfaces.REGISTER)['surfaces']}
    expected = {
        'iana.dns-parameters.dns-parameters-4.extensible-delegation-indirection-temporary-registered-2026-10-16-expires-2027-10-16.1': ('caller-owned', '0.198.0', '54'),
        'iana.dns-parameters.dns-parameters-4.extensible-delegation-temporary-registered-2026-10-16-expires-2027-10-16.1': ('caller-owned', '0.198.0', '61440'),
        'iana.quic.quic-frame-types.reset-stream-at.1': ('caller-owned', '0.148.0', '0x24'),
        'iana.quic.quic-transport.reset-stream-at.1': ('caller-owned', '0.148.0', '0x1d'),
        'iana.smi-numbers.smi-numbers-1.3.6.1.5.5.7.1.id-pe-mtccertificationauthority-sha256.1': ('future-work', '0.104.0', '38'),
        'iana.smi-numbers.smi-numbers-1.3.6.1.5.5.7.6.id-alg-mtcproof.1': ('future-work', '0.104.0', '67'),
        'iana.smi-numbers.smi-numbers-1.3.6.1.5.5.7.25.id-rdna-trustanchorid.1': ('caller-owned', '0.104.0', '3'),
        'iana.tls-extensiontype-values.alpn-protocol-ids.0x6e-0x2d-0x70-0x61-0x6d-0x70-0x2f-0x33-n-pamp-3.1': ('caller-owned', '0.188.0', 'N-PAMP, crypto generation 3'),
    }
    for name, (disposition, owner, value) in expected.items():
        row = rows[name]
        assert (row['disposition'], row['owner']) == (disposition, owner)
        assert row['record']['fields']['value'] == value
        assert row['record']['references'] and all(
            reference['type'] == 'draft' for reference in row['record']['references'])


def test_october_errata_statuses_keep_verified_held_and_rejected_distinct() -> None:
    rows = {row['id']: row for row in lib.read_json(standards.ERRATA)['records']}
    assert len(rows) == 322
    for number, rfc, section in ((9406, 8701, "GLOBAL"), (9416, 9460, "2.1")):
        row = rows[number]
        assert (row["rfc"], row["section"], row["status"], row["disposition"]) == (
            rfc, section, "Reported", "track-not-applied")
    correction = rows[9407]
    assert (correction["rfc"], correction["type"], correction["status"], correction["disposition"]) == (
        9973, "Editorial", "Verified", "apply")
    assert (rows[9404]["rfc"], rows[9404]["section"], rows[9404]["status"], rows[9404]["disposition"]) == (
        9846, "4.2.2", "Reported", "track-not-applied")
    for identifier in (4395, 8753, 9040, 9169, 9264, 9270, 9272, 9273, 9274, 9281):
        assert (rows[identifier]['status'], rows[identifier]['disposition']) == ('Verified', 'apply')
    for identifier in (8738, 9231, 9271, 9282, 9283):
        assert (rows[identifier]['status'], rows[identifier]['disposition']) == ('Held for Document Update', 'track-not-applied')
    for identifier in (9020, 9021, 9279, 9280):
        assert (rows[identifier]['status'], rows[identifier]['disposition']) == ('Rejected', 'not-applicable')
    for identifier, rfc, status, disposition in (
        (9259, 5280, 'Verified', 'apply'),
        (2649, 5912, 'Rejected', 'not-applicable'),
        (9255, 5912, 'Verified', 'apply'),
        (5962, 5958, 'Held for Document Update', 'track-not-applied'),
        (9230, 9549, 'Verified', 'apply'),
        (9260, 9618, 'Held for Document Update', 'track-not-applied'),
    ):
        row = rows[identifier]
        assert (row['rfc'], row['status'], row['disposition']) == (rfc, status, disposition)


def test_current_bidirectional_closure() -> None:
    artifact = closure_build()
    assert len(artifact["sources"]) == 133
    assert len(artifact["plans"]) == 2229
    plans = {plan["version"]: plan for plan in artifact["plans"]}
    assert plans["0.34.9"]["boundary"] is None
    assert plans["0.34.10"]["boundary"]["class"] == "internal-security-design"
    assert plans["0.35.0"]["boundary"] is None
    assert plans["0.35.1"]["boundary"] is None
    assert plans["0.36.0"]["boundary"] is None
    assert plans["0.36.0"]["requirement_ids"] == ["BRY-REQ-ENC-0010"]
    assert plans["0.36.0"]["source_ids"] == ["itu:ITU-T.X.680-202102.pdf", "itu:ITU-T.X.681-202102.pdf"]
    assert plans["0.35.2"]["boundary"]["class"] == "internal-security-design"
    assert plans["0.35.3"]["boundary"]["class"] == "planned-authority-admission"
    assert plans["0.35.3"]["title"] == "HKDF With Explicit SHA-3 Selection"
    assert plans["0.26.1"]["title"] == "HKDF Public API Usability Acceptance"
    for patch in range(30, 56):
        assert plans[f"0.24.{patch}"]["boundary"]["class"] == "planned-authority-admission"
    # Preserve released platform stops and all four remaining backfill tasks;
    # RISC-V execution is deferred until qualifying native hardware exists.
    for patch, title in enumerate((
        "Windows Strict Protected Profiles",
        "Apple Silicon Resident/Clearing Profiles",
        "Facade Features And Package Reachability",
        "Acceleration Public Consumer Acceptance",
        "Acceleration Native Evidence Sweep",
        "Opt-In Acceleration Final Closure",
    ), start=50):
        assert plans[f"0.24.{patch}"]["title"] == title
    # The reusable-cryptography expansion must retain an authority boundary
    # at every implementation and acceptance stop, not just add version rows.
    for minor, last in enumerate((4, 4, 6, 5, 7, 5, 6, 5, 5), start=36):
        # v0.36.0 has an exact type-model requirement, asserted above.
        for patch in range(1 if minor == 36 else 0, last + 1):
            assert plans[f"0.{minor}.{patch}"]["boundary"]["class"] == "planned-authority-admission"
    last_patches = {388: 8, 389: 8, 390: 7, 391: 8, 398: 8, 480: 8}
    for minor in (*range(388, 402), 480):
        for patch in range(last_patches.get(minor, 7) + 1):
            assert plans[f"0.{minor}.{patch}"]["boundary"]["class"] == "planned-authority-admission"
    assert len(artifact["surfaces"]) == 4503
    assert len(artifact["requirements"]) == 183
    assert plans["0.31.0"]["requirement_ids"] == ["BRY-REQ-CRYPTO-0022"]
    assert plans["0.31.1"]["requirement_ids"] == ["BRY-REQ-CRYPTO-0009"]
    assert plans["0.29.1"]["requirement_ids"] == ["BRY-REQ-CRYPTO-0021"]
    assert len(artifact["local_rights"]) == 20
    assert plans["0.34.7"]["requirement_ids"] == ["BRY-REQ-ENC-0005"]
    assert plans["0.34.7"]["source_ids"] == plans["0.34.0"]["source_ids"]
    assert plans["0.34.8"]["requirement_ids"] == ["BRY-REQ-ENC-0006"]
    assert plans["0.34.8"]["source_ids"] == plans["0.34.0"]["source_ids"]
    assert plans["0.34.9"]["requirement_ids"] == ["BRY-REQ-ENC-0007"]
    assert plans["0.34.9"]["source_ids"] == plans["0.34.0"]["source_ids"]
    assert plans["0.35.0"]["requirement_ids"] == ["BRY-REQ-ENC-0008"]
    assert plans["0.35.0"]["source_ids"] == plans["0.34.0"]["source_ids"]
    assert plans["0.35.1"]["requirement_ids"] == ["BRY-REQ-ENC-0009"]
    assert plans["0.35.1"]["source_ids"] == plans["0.35.0"]["source_ids"]
    assert set(plans["0.34.0"]["source_ids"]) == {
        "itu:ITU-T.X.680-202102.pdf", "itu:ITU-T.X.690-202102.pdf", "itu:ITU-T.X.690-202109-Err1.pdf"}
    assert len(artifact["mutable_authorities"]) == 15
    assert len(artifact["blockers"]) == 3
    assert standards.json_bytes(artifact) == lib.CLOSURE.read_bytes()


def test_missing_surface_group_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    broken["surface_group"].pop()
    assert_fails("residual surface identities differ", residual_build, broken)


def test_duplicate_surface_group_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    broken["surface_group"].append(copy.deepcopy(broken["surface_group"][0]))
    assert_fails("duplicate or malformed stable IDs", residual_build, broken)


def test_repeated_explicit_surface_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    broken["surface_group"][0]["surface_ids"].append(
        broken["surface_group"][0]["surface_ids"][0]
    )
    assert_fails("malformed surface group", residual_build, broken)


def mutated_nonrepresentative(field: str, value) -> tuple[dict, dict]:
    register = copy.deepcopy(lib.read_json(surfaces.REGISTER))
    policy = copy.deepcopy(residual.read_policy())
    group = next(
        item
        for item in policy["surface_group"]
        if item["id"] == "BRY-REQ-APPLICATION-0130"
    )
    target_id = group["surface_ids"][1]
    target = next(item for item in register["surfaces"] if item["id"] == target_id)
    target[field] = value
    policy["surface_register_sha256"] = standards.sha256(
        standards.json_bytes(register)
    )
    return register, policy


def test_nonrepresentative_source_drift_fails() -> None:
    register, policy = mutated_nonrepresentative(
        "normative_sources", ["rfc:9954"]
    )
    assert_fails("unrelated surfaces", residual_build, policy, register)


def test_nonrepresentative_code_target_drift_fails() -> None:
    register, policy = mutated_nonrepresentative(
        "code_target", "crates/brynja-tls/src/other.rs"
    )
    assert_fails(
        "one implementation and test boundary",
        residual_build,
        policy,
        register,
    )


def test_nonrepresentative_test_target_drift_fails() -> None:
    register, policy = mutated_nonrepresentative(
        "test_target", "tests/surface/alpn.rs#other"
    )
    assert_fails(
        "one implementation and test boundary",
        residual_build,
        policy,
        register,
    )


def test_nonrepresentative_owner_drift_fails() -> None:
    register, policy = mutated_nonrepresentative("owner", "0.141.0")
    assert_fails(
        "contains incompatible surfaces", residual_build, policy, register
    )


def test_nonrepresentative_disposition_drift_fails() -> None:
    register, policy = mutated_nonrepresentative(
        "disposition", "future-work"
    )
    assert_fails(
        "contains incompatible surfaces", residual_build, policy, register
    )


def test_orphan_source_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    target = next(
        item for item in broken["surface_group"] if item["id"] == "BRY-REQ-PQ-0117"
    )
    target["sources"] = ["rfc:9954"]
    assert_fails("source-to-requirement closure", residual_build, broken)


def test_draft_identifier_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    broken["surface_group"][0]["sources"] = ["draft:unpublished"]
    assert_fails("unknown authority", residual_build, broken)


def test_missing_residual_section_binding_fails() -> None:
    broken = copy.deepcopy(
        residual.sections.read_policy(residual.SECTION_POLICY)
    )
    broken["binding"] = [
        item
        for item in broken["binding"]
        if not (
            item["requirement_id"] == "BRY-REQ-ECH-0142"
            and item["source_id"] == "rfc:9180"
        )
    ]
    assert_fails(
        "normative requirement/source binding set differs",
        residual_build,
        None,
        None,
        broken,
    )


def test_missing_residual_section_exclusion_fails() -> None:
    broken = copy.deepcopy(
        residual.sections.read_policy(residual.SECTION_POLICY)
    )
    broken["exclusion"].pop()
    assert_fails(
        "unmapped normative sections",
        residual_build,
        None,
        None,
        broken,
    )


def test_premature_owner_fails() -> None:
    broken = copy.deepcopy(residual.read_policy())
    broken["surface_group"][0]["owner"] = "1.0.0"
    assert_fails("contains incompatible surfaces", residual_build, broken)


def test_missing_rights_record_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    broken["local_right"].pop()
    assert_fails("rights coverage is incomplete", closure_build, broken)


def test_stale_mutable_guidance_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    broken["mutable_authority"][0]["status"] = "current"
    assert_fails("invalid mutable authority record", closure_build, broken)


def test_missing_hybrid_resolution_record_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    broken["blocker"] = [
        item
        for item in broken["blocker"]
        if item["id"] != "ecdhe-ml-kem-groups"
    ]
    assert_fails("blocker set is incomplete", closure_build, broken)


def test_missing_legacy_exclusion_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    target = next(
        item
        for item in broken["blocker"]
        if item["id"] == "legacy-non-rfc-sources"
    )
    target["surfaces"].pop()
    assert_fails("legacy source-rights blocker", closure_build, broken)


def test_source_blocked_requirement_cannot_be_actionable() -> None:
    broken = copy.deepcopy(lib.read_json(lib.MATRIX))
    target = next(
        item
        for item in broken["requirements"]
        if item["id"] == "BRY-REQ-LEGACY-0500"
    )
    target["lifecycle"] = "legacy"
    assert_fails(
        "must remain source blocked",
        closure_build,
        None,
        broken,
    )


def test_orphan_plan_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    target = next(
        item
        for item in broken["plan_boundary"]
        if "0.1.0" in item["versions"]
    )
    target["versions"].remove("0.1.0")
    assert_fails("plan-to-source boundary differs", closure_build, broken)


def test_optional_provider_and_fault_plans_have_explicit_boundaries() -> None:
    claims = closure.read_claims()
    for version, classification in (
        ("0.27.6", "internal-security-design"),
        ("0.27.7", "internal-security-design"),
    ):
        matches = [
            item for item in claims["plan_boundary"]
            if version in item["versions"]
        ]
        assert len(matches) == 1
        assert matches[0]["class"] == classification
        broken = copy.deepcopy(claims)
        for item in broken["plan_boundary"]:
            if version in item["versions"]:
                item["versions"].remove(version)
        assert_fails("plan-to-source boundary differs", closure_build, broken)


def test_unbound_fips_plan_fails() -> None:
    broken = copy.deepcopy(closure.read_claims())
    target = next(
        item
        for item in broken["plan_boundary"]
        if item["class"] == "authority-blocked"
    )
    target["blocker"] = "unknown"
    assert_fails("unknown blocker", closure_build, broken)


def main() -> int:
    count = support.run_tests(globals())
    print(f"{count} residual-closure tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
