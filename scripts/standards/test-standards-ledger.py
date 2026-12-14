#!/usr/bin/env python3
"""Positive and broken-fixture tests for the standards source ledger."""

from __future__ import annotations

import copy
import sys
import tempfile
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
import standards_lib as lib  # noqa: E402

from ledger_snapshot_cases import (  # noqa: E402
    assert_fails, checker, load_inputs,
    test_wrong_iana_registry_fails,
    test_xml_dtd_and_oversize_fail_before_parse,
    test_fetch_response_cap_fails,
    test_redirect_downgrade_fails,
    test_lock_scripts_cannot_generate_pins,
    test_checksum_set_and_bytes_fail_closed,
    test_manifest_only_mode_allows_absent_local_bytes,
    test_partial_local_cache_fails_when_verifying,
    test_errata_parser_uses_authoritative_identity,
    test_errata_parser_requires_one_authoritative_outcome,
)


def test_current_repository() -> None:
    ledger = checker.build_ledger()
    assert len(ledger["rfcs"]) == 105
    assert len(ledger["local_authorities"]) == 20
    notation = next(row for row in ledger["local_authorities"] if row["filename"] == "ITU-T.X.680-202102.pdf")
    assert notation["domains"] == ["asn1-schema", "ber-foundation", "cer-foundation", "der-foundation"] and notation["milestones"] == ["0.34.0", "0.34.7", "0.34.8", "0.34.9", "0.35.0", "0.35.1", "0.36.0"]
    assert notation["role"] == "asn1-notation"
    fields = next(row for row in ledger["local_authorities"] if row["filename"] == "ITU-T.X.681-202102.pdf")
    assert fields["domains"] == ["asn1-schema"] and fields["milestones"] == ["0.36.0"]
    assert fields["role"] == "asn1-field-types"
    assert len(ledger["registries"]) == 8
    assert any(item["number"] == 10024 for item in ledger["rfcs"])
    hybrid = next(
        item
        for item in ledger["blockers"]
        if item["id"] == "ecdhe-ml-kem-groups"
    )
    assert hybrid["status"] == "resolved"
    assert ledger["integrity"]["pin_provenance"]


def test_missing_rfc_domain_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["domain"][0]["rfcs"].remove(2119)
    assert_fails(
        "cover exactly every locked RFC",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_unknown_local_source_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["domain"][0]["local"].append("invented.pdf")
    assert_fails(
        "cover exactly every locked local source",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_non_https_source_fails() -> None:
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "SOURCES"
        source.write_text("1 http://www.rfc-editor.org/rfc/rfc1.txt role\n")
        assert_fails("unapproved HTTPS", lib.read_source_file, source, int)
    assert_fails(
        "unapproved HTTPS",
        lib.fetch,
        "http://www.rfc-editor.org/rfc-index.xml",
        max_bytes=1,
    )


def test_unallowlisted_registry_url_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["registry"][0]["url"] = "https://example.com/registry.xml"
    assert_fails(
        "not allowlisted",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_missing_upstream_pin_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    del broken["registry"][0]["expected_sha256"]
    assert_fails(
        "requires a pinned SHA-256",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_missing_pin_provenance_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["review"]["pin_provenance"] = ""
    assert_fails(
        "requires independent pin provenance",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_pin_mismatch_fails() -> None:
    assert_fails(
        "does not match pinned",
        lib.verify_sha256,
        b"upstream bytes",
        "0" * 64,
        "fixture",
    )


def test_duplicate_lifecycle_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["lifecycle"]["legacy"].append(5246)
    assert_fails(
        "multiple lifecycle",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_unknown_milestone_fails() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["domain"][0]["milestones"].append("9.9.9")
    assert_fails(
        "unknown roadmap milestones",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_hybrid_resolution_cannot_admit_drafts() -> None:
    policy, rfcs, local, _, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["blocker"][0]["drafts_forbidden"] = False
    assert_fails(
        "drafts_forbidden=True",
        checker.validate_policy,
        broken,
        rfcs,
        local,
    )


def test_unclosed_rfc_relationship_fails() -> None:
    policy, rfcs, _, index, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["closure_exclusion"].pop()
    assert_fails(
        "closure differs",
        checker.validate_closure,
        broken,
        index,
        set(rfcs),
    )


def test_stale_rfc_exclusion_fails() -> None:
    policy, rfcs, _, index, _ = load_inputs()
    broken = copy.deepcopy(policy)
    broken["closure_exclusion"].append(
        {
            "source": 2104,
            "relation": "updated-by",
            "target": 9999,
            "reason": "fixture",
        }
    )
    assert_fails(
        "closure differs",
        checker.validate_closure,
        broken,
        index,
        set(rfcs),
    )


def test_obsoleted_current_source_fails() -> None:
    policy, rfcs, _, index, _ = load_inputs()
    broken = copy.deepcopy(index)
    broken["rfcs"]["2104"]["obsoleted_by"] = [9999]
    assert_fails(
        "current RFC 2104 is obsoleted",
        checker.validate_closure,
        policy,
        broken,
        set(rfcs),
    )


def test_incomplete_errata_coverage_fails() -> None:
    _, rfcs, _, _, errata = load_inputs()
    broken = copy.deepcopy(errata)
    broken["reviewed_rfcs"].pop()
    assert_fails(
        "cover exactly every locked RFC",
        checker.validate_errata,
        broken,
        set(rfcs),
        lib.read_policy(),
    )


def test_duplicate_erratum_fails() -> None:
    _, rfcs, _, _, errata = load_inputs()
    broken = copy.deepcopy(errata)
    broken["records"].append(copy.deepcopy(broken["records"][0]))
    assert_fails(
        "duplicate or unlocked erratum",
        checker.validate_errata,
        broken,
        set(rfcs),
        lib.read_policy(),
    )


def test_errata_decision_drift_fails() -> None:
    _, rfcs, _, _, errata = load_inputs()
    broken = copy.deepcopy(errata)
    broken["records"][0]["disposition"] = "ignore"
    assert_fails(
        "invalid reviewed decision",
        checker.validate_errata,
        broken,
        set(rfcs),
        lib.read_policy(),
    )


def test_official_errata_drift_fails() -> None:
    _, rfcs, _, _, errata = load_inputs()
    broken = copy.deepcopy(errata)
    broken["records"][0]["section"] += "-changed"
    assert_fails(
        "does not match pinned",
        checker.validate_errata,
        broken,
        set(rfcs),
        lib.read_policy(),
    )


def test_unknown_errata_status_fails() -> None:
    assert_fails("unknown errata status", lib.errata_disposition, "Pending")


def main() -> int:
    tests = [
        value
        for name, value in sorted(globals().items())
        if name.startswith("test_") and callable(value)
    ]
    for test in tests:
        test()
    print(f"{len(tests)} standards-ledger tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
