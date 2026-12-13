#!/usr/bin/env python3
"""Validate a PARTIAL emitted-site candidate map; never qualify AES faults.

This is bookkeeping over pinned development observations, not a debugger run,
fault-injection receipt, production build identity, or admission decision.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import sys

from aes_archive_labels import (
    PATHS, REPLICAS, WIDTHS, actual_secret_readback_labels, capture_labels,
    completion_labels, fields, labels, outer_completion_labels, permit_labels,
    readback_labels, require, result_labels, retained_labels, secret_caller_labels,
    secret_destination_labels, secret_result_labels,
)
from aes_archive_completion import check_completion_records


ROOT = Path(__file__).resolve().parents[2]
MAP = "assurance/aes-fault-emitted-site-candidates.json"
SPEC = importlib.util.spec_from_file_location(
    "fault_source_inventory", Path(__file__).with_name("check-aes-fault-sites.py"))
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)


def validate(data, inventory, observation, capture_observation, retained_observation,
             result_observation, completion_observation, outer_completion_observation,
             permit_observation, readbacks_observation, secret_destination_observation,
             secret_result_observation, secret_caller_observation):
    fields(data, "schema status qualification source_inventory observation_record observation_sha256 capture_observation_record capture_observation_sha256 retained_observation_record retained_observation_sha256 result_observation_record result_observation_sha256 completion_observation_record completion_observation_sha256 outer_completion_observation_record outer_completion_observation_sha256 permit_observation_record permit_observation_sha256 readbacks_observation_record readbacks_observation_sha256 secret_destination_observation_record secret_destination_observation_sha256 secret_result_observation_record secret_result_observation_sha256 secret_caller_observation_record secret_caller_observation_sha256 family class owner phase mutation_family expected_outcome fault_results dc1_pairings capture_families capture_artifacts retained_family retained_artifacts result_families result_artifacts completion_family completion_artifacts outer_completion_artifacts permit_family permit_artifacts readbacks_family readbacks_artifacts secret_destination_family secret_destination_artifacts secret_result_artifacts secret_caller_artifacts artifacts limits")
    require(type(data["schema"]) is int and data["schema"] == 1)
    require(data["status"] == "partial-development-site-map" and data["qualification"] == "none")
    require(data["source_inventory"] == SOURCE.INVENTORY)
    require(data["observation_record"] == "assurance/aes-fault-local-recapture-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["observation_sha256"]) is not None)
    require(data["capture_observation_record"] == "assurance/aes-fault-capture-current-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["capture_observation_sha256"]) is not None)
    require(data["retained_observation_record"] == "assurance/aes-fault-retained-validation-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["retained_observation_sha256"]) is not None)
    require(data["result_observation_record"] == "assurance/aes-fault-result-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["result_observation_sha256"]) is not None)
    require(data["completion_observation_record"] == "assurance/aes-fault-completion-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["completion_observation_sha256"]) is not None)
    require(data["outer_completion_observation_record"] == "assurance/aes-fault-outer-completion-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["outer_completion_observation_sha256"]) is not None)
    require(data["permit_observation_record"] == "assurance/aes-fault-permit-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["permit_observation_sha256"]) is not None)
    require(data["readbacks_observation_record"] == "assurance/aes-fault-readbacks-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["readbacks_observation_sha256"]) is not None)
    require(data["secret_destination_observation_record"] ==
            "assurance/aes-fault-secret-destination-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["secret_destination_observation_sha256"])
            is not None)
    require(data["secret_result_observation_record"] ==
            "assurance/aes-fault-secret-result-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["secret_result_observation_sha256"])
            is not None)
    require(data["secret_caller_observation_record"] ==
            "assurance/aes-fault-secret-caller-map-observations.json")
    require(re.fullmatch(r"[0-9a-f]{64}", data["secret_caller_observation_sha256"])
            is not None)
    require(data["family"] == "local-key-copy" and data["class"] == "D3")
    require(data["owner"] == "operation-local" and data["phase"] == "use")
    require(data["mutation_family"] == "transient-byte")
    require(data["expected_outcome"] == "reject-or-correct")
    require(data["fault_results"] == [] and data["dc1_pairings"] == [])
    require(type(data["capture_families"]) is list and len(data["capture_families"]) == 2)
    require(type(data["capture_artifacts"]) is list and len(data["capture_artifacts"]) == 2)
    require(type(data["retained_artifacts"]) is list and len(data["retained_artifacts"]) == 2)
    require(type(data["result_artifacts"]) is list and len(data["result_artifacts"]) == 2)
    require(type(data["completion_artifacts"]) is list
            and len(data["completion_artifacts"]) == 2)
    require(type(data["outer_completion_artifacts"]) is list
            and len(data["outer_completion_artifacts"]) == 2)
    require(type(data["permit_artifacts"]) is list and len(data["permit_artifacts"]) == 2)
    require(type(data["readbacks_artifacts"]) is list
            and len(data["readbacks_artifacts"]) == 2)
    require(type(data["secret_destination_artifacts"]) is list
            and len(data["secret_destination_artifacts"]) == 2)
    require(type(data["secret_result_artifacts"]) is list
            and len(data["secret_result_artifacts"]) == 2)
    require(type(data["secret_caller_artifacts"]) is list
            and len(data["secret_caller_artifacts"]) == 2)
    require(type(data["limits"]) is list and len(data["limits"]) >= 3)
    require(all(type(value) is str and value.strip() for value in data["limits"]))
    families, bypasses = SOURCE.validate(inventory)
    require(inventory["artifact_mappings"] == [])
    matching = [s for s in inventory["sites"] if s["id"] == data["family"]]
    require(len(matching) == 1)
    site = matching[0]
    require(site["status"] == "open" and site["classes"] == [data["class"]])
    require(site["owners"] == [data["owner"]] and site["phase"] == data["phase"])
    require(site["mutation"] == data["mutation_family"])
    require(site["outcome"] == data["expected_outcome"])
    fields(observation, "schema status qualification recorded_at_utc source_context reproduction observations limits")
    require(observation["schema"] == 1 and observation["qualification"] == "none")
    require(observation["status"] == "partial-development-observations")
    require(type(data["artifacts"]) is list and len(data["artifacts"]) == 2)
    require(type(observation["observations"]) is list and len(observation["observations"]) == 2)
    hashes, all_labels = set(), []
    expected_cases = [f"aes{width * 8}/{path}" for width in WIDTHS for path in PATHS]
    for artifact, observed in zip(data["artifacts"], observation["observations"]):
        fields(artifact, "status binary_sha256 toolchain arch caller_symbol call_offsets copy_leaf_symbol word_load_offset word_store_offset width_bytes paths word_offsets_by_width")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None and digest not in hashes)
        hashes.add(digest)
        for mapped, recorded in (("binary_sha256", "binary_sha256"),
                                 ("toolchain", "toolchain"), ("arch", "arch"),
                                 ("caller_symbol", "function"), ("call_offsets", "call_offsets")):
            require(artifact[mapped] == observed[recorded])
        require(artifact["copy_leaf_symbol"] == observed["copy_leaf"]["symbol"])
        require(artifact["word_load_offset"] == observed["copy_leaf"]["events"]["word_load"])
        require(artifact["word_store_offset"] == observed["copy_leaf"]["events"]["word_store"])
        require(artifact["width_bytes"] == WIDTHS and artifact["paths"] == PATHS)
        require(artifact["word_offsets_by_width"] == {
            str(width): list(range(0, width, 8)) for width in WIDTHS
        })
        require(observed["baseline_cases"] == expected_cases)
        all_labels.extend(labels(artifact))
    require(len(all_labels) == 252 and len(set(all_labels)) == len(all_labels))
    fields(capture_observation, "schema status qualification recorded_at_utc source_context reproduction case_matrix artifacts limits")
    require(type(capture_observation["schema"]) is int and capture_observation["schema"] == 1)
    require(capture_observation["status"] == "partial-development-observations")
    require(capture_observation["qualification"] == "none")
    require(capture_observation["case_matrix"] == {
        "width_bytes": WIDTHS, "owners": ["cached", "ephemeral"],
        "paths": PATHS, "scopes": ["key", "input"], "count_per_artifact": 36,
    })
    require(type(capture_observation["artifacts"]) is list
            and len(capture_observation["artifacts"]) == 2)
    for family, name, scope, phase in zip(
            data["capture_families"], ("key-capture", "block-capture"),
            ("key", "input"), ("import", "use")):
        fields(family, "family scope class owner phase mutation_family expected_outcome")
        require(family == {"family": name, "scope": scope, "class": "D3",
                           "owner": ["cached", "operation-local"], "phase": phase,
                           "mutation_family": "transient-byte",
                           "expected_outcome": "reject-or-correct"})
        source = [site for site in inventory["sites"] if site["id"] == name]
        require(len(source) == 1 and source[0]["status"] == "open")
        require(source[0]["classes"] == [family["class"]])
        require(source[0]["owners"] == family["owner"] and source[0]["phase"] == phase)
        require(source[0]["mutation"] == family["mutation_family"])
        require(source[0]["outcome"] == family["expected_outcome"])
    capture_hashes = set()
    for artifact, recorded, local in zip(data["capture_artifacts"],
                                         capture_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in capture_hashes)
        capture_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"])
        require(recorded["arch"] == local["arch"] == "x86_64")
        require(recorded["baseline_count"] == 36)
        require(recorded["capture"]["symbol"] ==
                "brynja_crypto::aes::fault_integrity::capture::pair")
        require(recorded["capture"]["events"]["first_call"] == 39)
        require(recorded["capture"]["events"]["second_call"] == 60)
        require(recorded["copy"]["symbol"] == local["copy_leaf_symbol"])
        require(recorded["copy"]["events"]["return"] == 62)
        require(recorded["capture"]["shape"] == recorded["wrapper"]["shape"] ==
                recorded["copy"]["shape"])
        for family in data["capture_families"]:
            all_labels.extend(capture_labels(artifact, family))
    fields(data["retained_family"], "family class owner phase mutation_family expected_outcome")
    require(data["retained_family"] == {
        "family": "retained-key", "class": "D2",
        "owner": ["cached", "operation-local"], "phase": "lifetime",
        "mutation_family": "persistent-byte", "expected_outcome": "retained-mismatch",
    })
    retained_site = [s for s in inventory["sites"] if s["id"] == "retained-key"]
    require(len(retained_site) == 1 and retained_site[0]["status"] == "open")
    require(retained_site[0]["classes"] == ["D2"])
    require(retained_site[0]["owners"] == data["retained_family"]["owner"])
    require(retained_site[0]["phase"] == "lifetime")
    require(retained_site[0]["mutation"] == "persistent-byte")
    require(retained_site[0]["outcome"] == "retained-mismatch")
    fields(retained_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(type(retained_observation["schema"]) is int and retained_observation["schema"] == 1)
    require(retained_observation["status"] == "partial-development-observations")
    require(retained_observation["qualification"] == "none")
    require(type(retained_observation["artifacts"]) is list
            and len(retained_observation["artifacts"]) == 2)
    retained_hashes = set()
    expected_retained_cases = [f"aes{width * 8}/{owner}/{path}"
                               for width in WIDTHS
                               for owner in ("cached", "ephemeral") for path in PATHS]
    for artifact, recorded, local in zip(data["retained_artifacts"],
                                         retained_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in retained_hashes)
        retained_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"])
        require(recorded["arch"] == local["arch"] == "x86_64")
        require(recorded["call_offsets"] == [88, 233])
        retained_symbol = "brynja_crypto::aes::fault_integrity::retained::Retained"
        prefix = (retained_symbol if recorded["toolchain"] == "1.90.0"
                  else "<" + retained_symbol + ">")
        require(recorded["compute_symbol"] == prefix + "::compute")
        require(recorded["validate_symbol"] == prefix + "::validate")
        require(recorded["baseline_cases"] == expected_retained_cases)
        all_labels.extend(retained_labels(artifact))
    fields(result_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(result_observation["schema"] == 1)
    require(result_observation["status"] == "partial-development-observations")
    require(result_observation["qualification"] == "none")
    require(type(result_observation["artifacts"]) is list
            and len(result_observation["artifacts"]) == 2)
    require(type(data["result_families"]) is list and len(data["result_families"]) == 2)
    for family, name in zip(data["result_families"], ("primary-result", "secondary-result")):
        fields(family, "family class owner phase mutation_family expected_outcome")
        require(family == {"family": name, "class": "D1",
                           "owner": ["cached", "operation-local"], "phase": "use",
                           "mutation_family": "transient-byte",
                           "expected_outcome": "reject-or-correct"})
        site = [s for s in inventory["sites"] if s["id"] == name]
        require(len(site) == 1 and site[0]["status"] == "open")
        require(site[0]["classes"] == ["D1"] and site[0]["owners"] == family["owner"])
        require(site[0]["phase"] == "use" and site[0]["mutation"] == "transient-byte")
        require(site[0]["outcome"] == "reject-or-correct")
    result_hashes = set()
    for artifact, recorded, local in zip(data["result_artifacts"],
                                         result_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in result_hashes)
        result_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["compute_symbol"] == next(
            item["compute_symbol"] for item in retained_observation["artifacts"]
            if item["binary_sha256"] == digest))
        require(recorded["primary_call_offsets"] == {"16": 184, "24": 170, "32": 198})
        require(recorded["primary_return_offset"] == 203)
        require(recorded["secondary_call_offset"] == 221)
        require(recorded["secondary_return_offset"] == 226)
        require(recorded["baseline_cases"] == expected_retained_cases)
        for family in data["result_families"]:
            all_labels.extend(result_labels(artifact, family))
    check_completion_records(
        data, inventory, all_labels, expected_retained_cases, retained_observation,
        completion_observation, outer_completion_observation, permit_observation,
        readbacks_observation, secret_destination_observation,
        secret_result_observation, secret_caller_observation,
    )
    require(len(all_labels) == 1158 and len(set(all_labels)) == len(all_labels))
    require(families == 22 and bypasses == 9)
    return len(hashes), len(all_labels), families - 10, bypasses


def check(root=ROOT):
    map_path = SOURCE.file_at(root, MAP)
    data = SOURCE.load(map_path)
    inventory = SOURCE.load(SOURCE.file_at(root, data["source_inventory"]))
    observation_path = SOURCE.file_at(root, data["observation_record"])
    raw = observation_path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == data["observation_sha256"])
    observation = SOURCE.load(observation_path)
    capture_path = SOURCE.file_at(root, data["capture_observation_record"])
    capture_raw = capture_path.read_bytes()
    require(hashlib.sha256(capture_raw).hexdigest() == data["capture_observation_sha256"])
    capture_observation = SOURCE.load(capture_path)
    retained_path = SOURCE.file_at(root, data["retained_observation_record"])
    retained_raw = retained_path.read_bytes()
    require(hashlib.sha256(retained_raw).hexdigest() == data["retained_observation_sha256"])
    retained_observation = SOURCE.load(retained_path)
    result_path = SOURCE.file_at(root, data["result_observation_record"])
    result_raw = result_path.read_bytes()
    require(hashlib.sha256(result_raw).hexdigest() == data["result_observation_sha256"])
    result_observation = SOURCE.load(result_path)
    completion_path = SOURCE.file_at(root, data["completion_observation_record"])
    completion_raw = completion_path.read_bytes()
    require(hashlib.sha256(completion_raw).hexdigest() == data["completion_observation_sha256"])
    completion_observation = SOURCE.load(completion_path)
    outer_completion_path = SOURCE.file_at(root, data["outer_completion_observation_record"])
    outer_completion_raw = outer_completion_path.read_bytes()
    require(hashlib.sha256(outer_completion_raw).hexdigest()
            == data["outer_completion_observation_sha256"])
    outer_completion_observation = SOURCE.load(outer_completion_path)
    permit_path = SOURCE.file_at(root, data["permit_observation_record"])
    permit_raw = permit_path.read_bytes()
    require(hashlib.sha256(permit_raw).hexdigest() == data["permit_observation_sha256"])
    permit_observation = SOURCE.load(permit_path)
    readbacks_path = SOURCE.file_at(root, data["readbacks_observation_record"])
    readbacks_raw = readbacks_path.read_bytes()
    require(hashlib.sha256(readbacks_raw).hexdigest() == data["readbacks_observation_sha256"])
    readbacks_observation = SOURCE.load(readbacks_path)
    secret_path = SOURCE.file_at(root, data["secret_destination_observation_record"])
    secret_raw = secret_path.read_bytes()
    require(hashlib.sha256(secret_raw).hexdigest() ==
            data["secret_destination_observation_sha256"])
    secret_destination_observation = SOURCE.load(secret_path)
    secret_result_path = SOURCE.file_at(root, data["secret_result_observation_record"])
    secret_result_raw = secret_result_path.read_bytes()
    require(hashlib.sha256(secret_result_raw).hexdigest() ==
            data["secret_result_observation_sha256"])
    secret_result_observation = SOURCE.load(secret_result_path)
    secret_caller_path = SOURCE.file_at(root, data["secret_caller_observation_record"])
    secret_caller_raw = secret_caller_path.read_bytes()
    require(hashlib.sha256(secret_caller_raw).hexdigest() ==
            data["secret_caller_observation_sha256"])
    secret_caller_observation = SOURCE.load(secret_caller_path)
    return validate(data, inventory, observation, capture_observation,
                    retained_observation, result_observation, completion_observation,
                    outer_completion_observation, permit_observation,
                    readbacks_observation, secret_destination_observation,
                    secret_result_observation, secret_caller_observation)


def main():
    try:
        require(len(sys.argv) == 1)
        artifacts, labels_count, unmapped, bypasses = check()
    except (OSError, ValueError, TypeError, KeyError):
        print("Partial emitted-site map invalid; no qualification performed.", file=sys.stderr)
        return 2
    print(f"Partial emitted map valid: {artifacts} pinned test artifacts; {labels_count} baseline context labels.")
    print(f"Other source families wholly unmapped: {unmapped}; bypass families OPEN: {bypasses}.")
    print("No fault results, DC1 pairings, qualified builds or public admission.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
