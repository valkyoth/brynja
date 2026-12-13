"""Protocol surface registry inputs and snapshot cases."""

from __future__ import annotations

import copy
import importlib.util
import tempfile
from pathlib import Path

import standards_lib as standards
import surface_lib as lib

SPEC = importlib.util.spec_from_file_location(
    "check_protocol_surfaces",
    Path(__file__).with_name("check-protocol-surfaces.py"),
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load protocol-surface checker")
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def assert_fails(expected: str, function, *args, **kwargs) -> None:
    try:
        function(*args, **kwargs)
    except RuntimeError as error:
        if expected not in str(error):
            raise AssertionError(f"expected {expected!r} in {error!r}") from error
        return
    raise AssertionError("expected validation failure")


def inputs() -> tuple[dict, dict, list[dict]]:
    policy = lib.read_json(lib.POLICY)
    ledger = lib.read_json(standards.LEDGER)
    projected = []
    collections = {entry["id"]: entry for entry in ledger["registries"]}
    for collection_id, collection in sorted(collections.items()):
        projected.append(
            lib.project_collection(
                collection,
                (
                    standards.IANA_DIRECTORY / f"{collection_id}.xml"
                ).read_bytes(),
            )
        )
    return policy, ledger, projected


def bind(policy: dict, ledger: dict) -> None:
    policy["source_ledger_sha256"] = standards.sha256(
        standards.json_bytes(ledger)
    )


def test_unknown_registry_rule_fails() -> None:
    policy, ledger, projected = inputs()
    broken = copy.deepcopy(policy)
    broken["collections"][0]["registry_rules"][0]["ids"] = ["invented"]
    assert_fails(
        "rules reference unknown registries",
        checker.validate_policy,
        broken,
        ledger,
        projected,
    )


def test_overlapping_registry_rule_fails() -> None:
    policy, ledger, projected = inputs()
    broken = copy.deepcopy(policy)
    first = broken["collections"][0]["registry_rules"][0]["ids"][0]
    broken["collections"][0]["registry_rules"][1]["ids"].append(first)
    assert_fails(
        "duplicate registry rules",
        checker.validate_policy,
        broken,
        ledger,
        projected,
    )


def test_unmatched_override_fails() -> None:
    policy, ledger, projected = inputs()
    broken = copy.deepcopy(policy)
    broken["entry_overrides"][0]["selector"]["equals"] = "not-present"
    assert_fails(
        "must match exactly one record",
        checker.validate_policy,
        broken,
        ledger,
        projected,
    )


def test_duplicate_override_fails() -> None:
    policy, ledger, projected = inputs()
    broken = copy.deepcopy(policy)
    broken["entry_overrides"].append(
        copy.deepcopy(broken["entry_overrides"][0])
    )
    assert_fails(
        "duplicate entry override selector",
        checker.validate_policy,
        broken,
        ledger,
        projected,
    )


def test_policy_classification_drift_changes_register() -> None:
    policy, ledger, _ = inputs()
    original = standards.json_bytes(checker.build_register(policy, ledger))
    changed = copy.deepcopy(policy)
    changed["decisions"][0]["decision"]["disposition"] = "intentionally-rejected"
    updated = standards.json_bytes(checker.build_register(changed, ledger))
    assert original != updated


def test_snapshot_hash_drift_fails() -> None:
    policy, ledger, _ = inputs()
    broken = copy.deepcopy(ledger)
    broken["registries"][0]["sha256"] = "0" * 64
    bind(policy, broken)
    assert_fails(
        "differs from source ledger",
        checker.build_register,
        policy,
        broken,
    )


def test_duplicate_nested_registry_fails() -> None:
    collection = {
        "id": "fixture",
        "sha256": standards.sha256(b"fixture"),
        "url": "https://www.iana.org/assignments/quic/quic.xml",
    }
    xml = b"""<registry xmlns="http://www.iana.org/assignments" id="fixture">
    <registry id="same"><title>One</title></registry>
    <registry id="same"><title>Two</title></registry></registry>"""
    assert_fails(
        "missing or duplicate registry ID",
        lib.project_collection,
        collection,
        xml,
    )


def test_xml_entity_fails() -> None:
    collection = {
        "id": "fixture",
        "sha256": "0" * 64,
        "url": "https://www.iana.org/assignments/quic/quic.xml",
    }
    xml = b"""<!DOCTYPE registry [<!ENTITY x "boom">]>
    <registry xmlns="http://www.iana.org/assignments" id="fixture">
    <registry id="one"><title>&x;</title></registry></registry>"""
    assert_fails(
        "DTD and entity declarations are forbidden",
        lib.project_collection,
        collection,
        xml,
    )


def test_duplicate_json_key_fails() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "duplicate.json"
        path.write_text('{"schema": 1, "schema": 2}', encoding="utf-8")
        assert_fails("duplicate JSON key", lib.read_json, path)
