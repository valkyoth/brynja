"""Completion and readback sections of the archived development record."""

import re

from aes_archive_labels import (
    PATHS, WIDTHS, actual_secret_readback_labels, completion_labels, fields,
    outer_completion_labels, permit_labels, readback_labels, require,
    secret_caller_labels, secret_destination_labels, secret_result_labels,
)


def check_completion_records(
    data, inventory, all_labels, expected_retained_cases, retained_observation,
    completion_observation, outer_completion_observation, permit_observation,
    readbacks_observation, secret_destination_observation,
    secret_result_observation, secret_caller_observation,
):
    fields(data["completion_family"], "family classes owner phase mutation_family expected_outcome")
    require(data["completion_family"] == {
        "family": "completion", "classes": ["L1", "C1"],
        "owner": ["cached", "operation-local"], "phase": "use",
        "mutation_family": "codeword-or-bypass", "expected_outcome": "bypass-obligation",
    })
    completion_site = [s for s in inventory["sites"] if s["id"] == "completion"]
    require(len(completion_site) == 1 and completion_site[0]["status"] == "open")
    require(completion_site[0]["classes"] == ["L1", "C1"])
    require(completion_site[0]["owners"] == data["completion_family"]["owner"])
    require(completion_site[0]["phase"] == "use")
    require(completion_site[0]["mutation"] == "codeword-or-bypass")
    require(completion_site[0]["outcome"] == "bypass-obligation")
    fields(completion_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(completion_observation["schema"] == 1)
    require(completion_observation["status"] == "partial-development-observations")
    require(completion_observation["qualification"] == "none")
    require(type(completion_observation["artifacts"]) is list
            and len(completion_observation["artifacts"]) == 2)
    completion_hashes = set()
    for artifact, recorded, local in zip(data["completion_artifacts"],
                                         completion_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in completion_hashes)
        completion_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["compute_symbol"] == next(
            item["compute_symbol"] for item in retained_observation["artifacts"]
            if item["binary_sha256"] == digest))
        require(recorded["store_offset"] == 272 and recorded["return_offset"] == 276)
        require(recorded["baseline_cases"] == expected_retained_cases)
        all_labels.extend(completion_labels(artifact))
    fields(outer_completion_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(outer_completion_observation["schema"] == 1)
    require(outer_completion_observation["status"] == "partial-development-observations")
    require(outer_completion_observation["qualification"] == "none")
    require(type(outer_completion_observation["artifacts"]) is list
            and len(outer_completion_observation["artifacts"]) == 2)
    outer_hashes = set()
    expected_outer_cases = [f"aes{width * 8}/operation-local/{path}"
                            for width in WIDTHS for path in PATHS]
    for artifact, recorded, local in zip(data["outer_completion_artifacts"],
                                         outer_completion_observation["artifacts"],
                                         data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in outer_hashes)
        outer_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["inner_symbol"] == next(
            item["compute_symbol"] for item in retained_observation["artifacts"]
            if item["binary_sha256"] == digest))
        require(recorded["inner_store_offset"] == 272)
        expected = ({"1.90.0": (863, 2094), "1.100.0": (606, 1295)})[local["toolchain"]]
        outer_base = "brynja_crypto::aes::fault_integrity::retained::ephemeral::Ephemeral"
        expected_outer_symbol = (outer_base if local["toolchain"] == "1.90.0"
                                 else "<" + outer_base + ">") + "::compute"
        require(recorded["outer_symbol"] == expected_outer_symbol)
        require((recorded["outer_inner_call_offset"], recorded["outer_store_offset"])
                == expected)
        require(recorded["baseline_cases"] == expected_outer_cases)
        all_labels.extend(outer_completion_labels(artifact))
    fields(data["permit_family"], "family classes owner phase mutation_family expected_outcome")
    require(data["permit_family"] == {
        "family": "final-permit", "classes": ["L1", "C1"],
        "owner": ["cached", "operation-local"], "phase": "release",
        "mutation_family": "codeword-or-bypass", "expected_outcome": "bypass-obligation",
    })
    permit_site = [s for s in inventory["sites"] if s["id"] == "final-permit"]
    require(len(permit_site) == 1 and permit_site[0]["status"] == "open")
    require(permit_site[0]["classes"] == ["L1", "C1"])
    require(permit_site[0]["owners"] == data["permit_family"]["owner"])
    require(permit_site[0]["phase"] == "release")
    require(permit_site[0]["mutation"] == "codeword-or-bypass")
    require(permit_site[0]["outcome"] == "bypass-obligation")
    fields(permit_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(permit_observation["schema"] == 1)
    require(permit_observation["status"] == "partial-development-observations")
    require(permit_observation["qualification"] == "none")
    require(type(permit_observation["artifacts"]) is list
            and len(permit_observation["artifacts"]) == 2)
    permit_hashes = set()
    expected_permit_cases = [f"aes{width * 8}/{owner}/{path}"
                             for width in WIDTHS
                             for owner in ("cached", "ephemeral") for path in PATHS]
    for artifact, recorded, local in zip(data["permit_artifacts"],
                                         permit_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in permit_hashes)
        permit_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["permit_symbol"] ==
                "brynja_crypto::aes::fault_integrity::authorization_model::permit_fresh")
        expected = {"1.90.0": (21, 49, 146, 397),
                    "1.100.0": (20, 47, 143, 240)}[local["toolchain"]]
        require((recorded["deny_store_offset"], recorded["receipt_call_offset"],
                 recorded["guarded_call_offset"], recorded["return_offset"]) == expected)
        require(recorded["baseline_cases"] == expected_permit_cases)
        all_labels.extend(permit_labels(artifact))
    fields(data["readbacks_family"], "family classes owner phase mutation_family expected_outcome")
    require(data["readbacks_family"] == {
        "family": "readbacks", "classes": ["C1"],
        "owner": ["cached", "operation-local"], "phase": "release",
        "mutation_family": "single-bypass", "expected_outcome": "bypass-obligation",
    })
    readback_site = [s for s in inventory["sites"] if s["id"] == "readbacks"]
    require(len(readback_site) == 1 and readback_site[0]["status"] == "open")
    require(readback_site[0]["classes"] == ["C1"])
    require(readback_site[0]["owners"] == data["readbacks_family"]["owner"])
    require(readback_site[0]["phase"] == "release")
    require(readback_site[0]["mutation"] == "single-bypass")
    require(readback_site[0]["outcome"] == "bypass-obligation")
    fields(readbacks_observation, "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(readbacks_observation["schema"] == 1)
    require(readbacks_observation["status"] == "partial-development-observations")
    require(readbacks_observation["qualification"] == "none")
    require(type(readbacks_observation["artifacts"]) is list
            and len(readbacks_observation["artifacts"]) == 2)
    readback_hashes = set()
    for artifact, recorded, local in zip(data["readbacks_artifacts"],
                                         readbacks_observation["artifacts"], data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in readback_hashes)
        readback_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["guarded_symbol"] ==
                "brynja_crypto::aes::fault_integrity::transaction::guarded_write")
        require(recorded["check_symbol"] ==
                "brynja_crypto::aes::fault_integrity::transaction::check")
        expected = {"1.90.0": ([459, 486], [456, 480]),
                    "1.100.0": ([327, 354], [324, 348])}[local["toolchain"]]
        require((recorded["call_offsets"], recorded["selector_offsets"]) == expected)
        require(recorded["baseline_cases"] == expected_permit_cases)
        all_labels.extend(readback_labels(artifact))
    fields(data["secret_destination_family"],
           "family classes owner phase mutation_family expected_outcome")
    require(data["secret_destination_family"] == {
        "family": "secret-destination", "classes": ["D4", "C1"],
        "owner": ["cached", "operation-local"], "phase": "release",
        "mutation_family": "destination-or-bypass",
        "expected_outcome": "destination-obligation",
    })
    secret_site = [s for s in inventory["sites"] if s["id"] == "secret-destination"]
    require(len(secret_site) == 1 and secret_site[0]["status"] == "open")
    require(secret_site[0]["classes"] == ["D4", "C1"])
    require(secret_site[0]["owners"] == data["secret_destination_family"]["owner"])
    require(secret_site[0]["phase"] == "release")
    require(secret_site[0]["mutation"] == "destination-or-bypass")
    require(secret_site[0]["outcome"] == "destination-obligation")
    fields(secret_destination_observation,
           "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(secret_destination_observation["schema"] == 1)
    require(secret_destination_observation["status"] == "partial-development-observations")
    require(secret_destination_observation["qualification"] == "none")
    require(type(secret_destination_observation["artifacts"]) is list
            and len(secret_destination_observation["artifacts"]) == 2)
    secret_hashes = set()
    expected_secret_cases = [f"aes{width * 8}/{owner}/{path}"
                             for width in WIDTHS
                             for owner in ("cached", "ephemeral")
                             for path in ("encrypt", "decrypt")]
    prefix = "brynja_crypto::aes::fault_integrity::retained::"
    for artifact, recorded, local in zip(data["secret_destination_artifacts"],
                                         secret_destination_observation["artifacts"],
                                         data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in secret_hashes)
        secret_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["toolchain"] == local["toolchain"] and recorded["arch"] == "x86_64")
        require(recorded["validate_symbol"] ==
                "brynja_crypto::aes::fault_integrity::transaction::validate")
        require(recorded["validate_check_offsets"] == [23, 48])
        legacy = local["toolchain"] == "1.90.0"
        expected_owners = {
            "cached": {"symbol": (prefix + "Cached::secret" if legacy else
                                   "<" + prefix + "Cached>::secret"),
                       "address": 0x108660 if legacy else 0xc4d80,
                       "guarded": 626 if legacy else 446,
                       "validate": 743 if legacy else 524,
                       "permit": 817 if legacy else 598},
            "ephemeral": {"symbol": (prefix + "ephemeral::Ephemeral::secret_profile"
                                       if legacy else
                                       "<" + prefix + "ephemeral::Ephemeral>::secret_profile"),
                          "address": 0x109b00 if legacy else 0xc2770,
                          "guarded": 657 if legacy else 490,
                          "validate": 783 if legacy else 577,
                          "permit": 857 if legacy else 651},
        }
        require(recorded["owners"] == expected_owners)
        require(recorded["baseline_cases"] == expected_secret_cases)
        all_labels.extend(secret_destination_labels(artifact))
        all_labels.extend(actual_secret_readback_labels(artifact))
    fields(secret_result_observation,
           "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(secret_result_observation["schema"] == 1)
    require(secret_result_observation["status"] == "partial-development-observations")
    require(secret_result_observation["qualification"] == "none")
    require(secret_result_observation["source_context"]["clean_checkout"] is False)
    require(type(secret_result_observation["artifacts"]) is list
            and len(secret_result_observation["artifacts"]) == 2)
    result_hashes = set()
    for artifact, recorded, local in zip(data["secret_result_artifacts"],
                                         secret_result_observation["artifacts"],
                                         data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        fields(recorded, "schema status qualification arch toolchain binary_sha256 complete_symbol complete_address owners baseline_cases limits")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in result_hashes)
        result_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["schema"] == 1 and recorded["arch"] == "x86_64")
        require(recorded["status"] == "development-secret-result-construction-observed")
        require(recorded["qualification"] == "none")
        require(recorded["toolchain"] == local["toolchain"])
        legacy = local["toolchain"] == "1.90.0"
        complete_symbol = "brynja_crypto::aes::fault_integrity::transaction::Operation::complete"
        if not legacy:
            complete_symbol = ("<brynja_crypto::aes::fault_integrity::transaction::Operation>"
                               "::complete")
        require(recorded["complete_symbol"] == complete_symbol)
        require(recorded["complete_address"] == (0x10bf80 if legacy else 0xc37c0))
        expected_owners = {
            "cached": {"complete": 834 if legacy else 616,
                       "pointer_store": 908 if legacy else 687,
                       "length_store": 912 if legacy else 691,
                       "result_register": "rbx"},
            "ephemeral": {"complete": 875 if legacy else 669,
                          "pointer_store": 928 if legacy else 722,
                          "length_store": 932 if legacy else 726,
                          "result_register": "rcx"},
        }
        require(recorded["owners"] == expected_owners)
        require(recorded["baseline_cases"] == expected_secret_cases)
        all_labels.extend(secret_result_labels(artifact))
    fields(secret_caller_observation,
           "schema status qualification recorded_at_utc source_context reproduction artifacts limits")
    require(secret_caller_observation["schema"] == 1)
    require(secret_caller_observation["status"] == "partial-development-observations")
    require(secret_caller_observation["qualification"] == "none")
    require(secret_caller_observation["source_context"]["clean_checkout"] is False)
    require(type(secret_caller_observation["artifacts"]) is list
            and len(secret_caller_observation["artifacts"]) == 2)
    caller_hashes = set()
    prefix = "brynja_crypto::aes::fault_integrity::retained::probe_tests::run_"
    for artifact, recorded, local in zip(data["secret_caller_artifacts"],
                                         secret_caller_observation["artifacts"],
                                         data["artifacts"]):
        fields(artifact, "binary_sha256 status")
        require(artifact["status"] == "baseline-observed-not-faulted")
        fields(recorded, "schema status qualification arch toolchain binary_sha256 callers baseline_cases limits")
        digest = artifact["binary_sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                and digest not in caller_hashes)
        caller_hashes.add(digest)
        require(digest == recorded["binary_sha256"] == local["binary_sha256"])
        require(recorded["schema"] == 1 and recorded["arch"] == "x86_64")
        require(recorded["status"] == "development-secret-fixture-caller-return-observed")
        require(recorded["qualification"] == "none")
        require(recorded["toolchain"] == local["toolchain"])
        legacy = local["toolchain"] == "1.90.0"
        expected_callers = {
            "cached": {"symbol": prefix + "cached",
                       "address": 0x113c60 if legacy else 0xdf560,
                       "call": 1114 if legacy else 985,
                       "status": 1131 if legacy else 997,
                       "status_instruction": ("cmpl $0x1,0x40(%rsp)" if legacy else
                                              "cmpl $0x1,0x358(%rsp)")},
            "ephemeral": {"symbol": prefix + "ephemeral",
                          "address": 0x1144e0 if legacy else 0xdfce0,
                          "call": 884 if legacy else 832,
                          "status": 889 if legacy else 837,
                          "status_instruction": ("cmpb $0x0,0x10(%rsp)" if legacy else
                                                 "cmpb $0x0,0x28(%rsp)")},
        }
        require(recorded["callers"] == expected_callers)
        require(recorded["baseline_cases"] == expected_secret_cases)
        all_labels.extend(secret_caller_labels(artifact))
