#!/usr/bin/env python3
"""Mutation tests for the cryptographic API-profile closure register."""

from __future__ import annotations

import copy
from pathlib import Path
from tempfile import TemporaryDirectory

import api_profile_model as model
import api_profile_operations
import rust_source_contract as rust_contract


def rejects(mutator, expected: str) -> None:
    policy = copy.deepcopy(model.read_policy())
    surfaces = copy.deepcopy(model.read_surfaces())
    mutator(policy, surfaces)
    try:
        model.build_register(policy, surfaces)
    except model.ProfileError as error:
        assert expected in str(error), str(error)
    else:
        raise AssertionError(f"mutation unexpectedly passed: {expected}")


def remove_assignment(policy: dict, _surfaces: dict) -> None:
    policy["assignment"][0]["ids"].remove("algorithm.sha2")


def remove_dimension(policy: dict, _surfaces: dict) -> None:
    policy["api"]["dimensions"].remove("bit-input")


def forbid_hash_bits(policy: dict, _surfaces: dict) -> None:
    profile = policy["profile"]["fixed-hash"]
    profile["required"].remove("bit-input")
    profile["forbidden"].append("bit-input")


def remove_ownership(policy: dict, _surfaces: dict) -> None:
    profile = policy["profile"]["aead"]
    profile["required"].remove("ownership")
    profile["not_applicable"].append("ownership")


def remove_field(policy: dict, _surfaces: dict) -> None:
    policy["secret-template"]["aead-key"]["fields"] = []


def remove_temporary(policy: dict, _surfaces: dict) -> None:
    policy["secret-template"]["private-key"]["temporaries"] = []


def remove_edge(policy: dict, _surfaces: dict) -> None:
    policy["lifecycle"]["edges"].remove("recoverable-unwind")


def replace_sanitizer(policy: dict, _surfaces: dict) -> None:
    policy["cleanup"]["mandatory_core_symbol"] = "crates/brynja-core/src/lib.rs#fake"


def remove_evidence(policy: dict, _surfaces: dict) -> None:
    policy["current-secret-owner"][0]["evidence"] = []


def remove_consumer(policy: dict, _surfaces: dict) -> None:
    policy["profile"]["protocol"]["consumers"] = []


def remove_rejection(policy: dict, _surfaces: dict) -> None:
    policy["rejection"]["values"].remove("downstream-hardened-marker-forgery")


def remove_residual(policy: dict, _surfaces: dict) -> None:
    policy["residual"]["risks"].remove("process-abort")


def change_source(policy: dict, _surfaces: dict) -> None:
    policy["reviewed-source"][0]["sha256"] = "0" * 64


def remove_surface(policy: dict, surfaces: dict) -> None:
    surfaces["surfaces"] = [
        row for row in surfaces["surfaces"] if row["id"] != "algorithm.sha2"
    ]
    policy["schema"]["surface_register_sha256"] = model.sha256(model.json_bytes(surfaces))


def require_adapter(policy: dict, _surfaces: dict) -> None:
    policy["cleanup"]["adapter_required_for_core"] = True


def fabricated_current_owner(policy: dict, _surfaces: dict) -> None:
    policy["current-secret-owner"][3] = {
        "id": "fabricated.not-a-real-owner",
        "symbol": "crates/brynja-core/src/secure_random.rs#Result",
        "sanitization_symbol": "crates/brynja-core/src/secure_random.rs#Result",
        "cleanup_callers": ["crates/brynja-core/src/secure_random.rs#Result"],
        "fields": ["invented:secret"],
        "temporaries": ["invented:secret"],
        "evidence": ["crates/brynja-core/tests/entropy.rs"],
        "storage": "fabricated",
    }


def fabricated_sanitizer(policy: dict, _surfaces: dict) -> None:
    owner = policy["current-secret-owner"][3]
    owner["sanitization_symbol"] = "crates/brynja-core/src/secure_random.rs#Result"


def inconsistent_owner_fields(policy: dict, _surfaces: dict) -> None:
    owner = next(
        item for item in policy["current-secret-owner"]
        if item["id"] == "core.secure-random"
    )
    owner["fields"][0] = "invented:secret"


def circular_registered_cleanup(policy: dict, _surfaces: dict) -> None:
    policy["registered-secret-owner"] = [{
        "capability": "algorithm.sha2",
        "id": "registered.algorithm.sha2",
        "symbol": "crates/brynja-core/src/secret_memory.rs#OwnedSecretRegion",
        "fields": ["region:secret", "state:public"],
        "temporaries": ["borrowed-view:secret"],
        "sanitization_symbol": "crates/brynja-sanitization/src/lib.rs#SanitizedSecret::clear",
        "cleanup_callers": ["crates/brynja-core/src/secret_memory.rs#OwnedSecretRegion::expose"],
        "evidence": ["crates/brynja-hash-sha2/tests/sha256.rs"],
        "storage": "crate-owned",
        "output_classification": "typed-secret-owned",
        "partial_failure_policy": "clear-complete-secret-destination",
    }]


def registration_supplies_cleanup_expression(policy: dict, surfaces: dict) -> None:
    circular_registered_cleanup(policy, surfaces)
    policy["registered-secret-owner"][0]["cleanup_expressions"] = {
        "crates/brynja-core/src/secret_memory.rs#OwnedSecretRegion::expose":
            "unwrap_or_default(",
    }


def duplicate_registered_coverage(policy: dict, _surfaces: dict) -> None:
    policy["registered-secret-owner"] = [
        {"capability": "algorithm.sha2"}, {"capability": "algorithm.sha2"},
    ]


def rejects_registered_contract_mismatch() -> None:
    policy = copy.deepcopy(model.read_policy())
    surfaces = copy.deepcopy(model.read_surfaces())
    circular_registered_cleanup(policy, surfaces)
    owner = policy["registered-secret-owner"][0]
    canonical = copy.deepcopy(owner)
    canonical["sanitization_symbol"] = (
        "crates/brynja-core/src/secret_memory_volatile.rs#zeroize_region_volatile"
    )
    contract = {"record": canonical}
    previous = model.contracts.REGISTERED_OWNER_CONTRACTS
    model.contracts.REGISTERED_OWNER_CONTRACTS = {owner["id"]: contract}
    try:
        model.build_register(policy, surfaces)
    except model.ProfileError as error:
        assert "registered owner differs from compiler contract" in str(error)
    else:
        raise AssertionError("registration differed from its canonical compiler contract")
    finally:
        model.contracts.REGISTERED_OWNER_CONTRACTS = previous


def downgrade_template(policy: dict, _surfaces: dict) -> None:
    policy["secret-template"]["private-key"]["secret_output_classification"] = "public-non-secret"


def remove_operation(policy: dict, _surfaces: dict) -> None:
    del policy["profile"]["aead"]["operations"]["open"]


def downgrade_operation(profile: str, operation: str):
    def mutate(policy: dict, _surfaces: dict) -> None:
        policy["profile"][profile]["operations"][operation]["output_classification"] = "public-non-secret"
    return mutate


def parser_rejects_comment_and_string_fabrication() -> None:
    with TemporaryDirectory(prefix="brynja-rust-contract-") as directory:
        root = Path(directory)
        source = root / "fixture.rs"
        source.write_text(
            '// struct Fabricated { invented: u8 }\n'
            'const TEXT: &str = "fn erase() {}";\n'
            'pub struct Real { field: u8 }\n',
            encoding="utf-8",
        )
        try:
            rust_contract.validate_type(root, "fixture.rs#Fabricated", {"invented"})
        except rust_contract.RustContractError:
            pass
        else:
            raise AssertionError("comment fabricated a Rust owner")
        try:
            rust_contract.validate_callable(root, "fixture.rs#erase")
        except rust_contract.RustContractError:
            pass
        else:
            raise AssertionError("string fabricated a Rust sanitizer")

        for name, candidate in (
            (
                "raw string",
                'const DECOY: &str = r#"pub struct Ghost { secret: u8 }"#;\n',
            ),
            (
                "raw byte string",
                'const DECOY: &[u8] = br##"pub struct Ghost { secret: u8 }"##;\n',
            ),
            (
                "disabled cfg",
                '#[cfg(any())]\npub struct Ghost { secret: u8 }\n',
            ),
            (
                "macro body",
                'macro_rules! decoy { () => { pub struct Ghost { secret: u8 } } }\n',
            ),
        ):
            source.write_text(candidate, encoding="utf-8")
            try:
                rust_contract.validate_type(root, "fixture.rs#Ghost", {"secret"})
            except rust_contract.RustContractError:
                pass
            else:
                raise AssertionError(f"{name} fabricated a Rust owner")

        source.write_text(
            'pub fn wipe() {}\n'
            'pub struct Ghost { secret: u8 }\n'
            'impl Ghost {\n'
            '    fn drop(&mut self) { self.wipe(); }\n'
            '    fn wipe(&mut self) {}\n'
            '}\n',
            encoding="utf-8",
        )
        try:
            rust_contract.validate_cleanup_binding(
                root,
                "fixture.rs#wipe",
                ["fixture.rs#Ghost::drop"],
                {"fixture.rs#Ghost::drop": "crate::wipe("},
            )
        except rust_contract.RustContractError:
            pass
        else:
            raise AssertionError("same-named method fabricated an exact sanitizer call")


def main() -> int:
    assert model.contracts.OPERATION_CONTRACTS is api_profile_operations.OPERATION_CONTRACTS
    helper = "scripts/cryptography/api_profile_operations.py"
    assert helper in model.contracts.REVIEWED_SOURCE_PATHS
    def corrupt_split_helper(policy, _surfaces):
        row = next(row for row in policy["reviewed-source"] if row["path"] == helper)
        row["sha256"] = "0" * 64
    rejects(corrupt_split_helper, "reviewed secret-state source changed: " + helper)
    print("Split operation contracts retain public exports and reject helper review drift")
    policy = model.read_policy()
    surfaces = model.read_surfaces()
    first = model.build_register(policy, surfaces)
    second = model.build_register(policy, surfaces)
    assert model.json_bytes(first) == model.json_bytes(second)
    assert len(first["capabilities"]) == 142
    poly = next(row for row in first["capabilities"] if row["id"] == "algorithm.poly1305")
    assert (poly["owner"], poly["profile"], poly["disposition"]) == ("0.31.0", "poly1305", "implemented")
    assert set(poly["operations"]) == {"import-key", "generate-authenticator", "verify-authenticator"}
    assert poly["operations"]["verify-authenticator"]["output_classification"] == "no-output"
    assert poly["operations"]["generate-authenticator"]["output_classification"] == "explicit-public-declassification"
    aead = next(row for row in first["capabilities"] if row["id"] == "algorithm.chacha20-poly1305")
    detached = "aead-detached-borrowed"
    assert (aead["owner"], aead["profile"], aead["disposition"]) == ("0.31.1", detached, "implemented")
    assert set(aead["operations"]) == {"seal", "open"}
    source = (model.ROOT / "crates/brynja-aead-chacha20poly1305/src/lib.rs").read_text()
    for replacement in ("fn open(", "pub fn open(never: Never) {} pub fn generate_key("):
        try:
            model.validate_detached_api(source.replace("pub fn open(", replacement))
        except model.ProfileError as error:
            assert "surface drifted: Opener" in str(error)
        else:
            raise AssertionError("missing or extra public AEAD operation accepted")
    def reassign(policy, _surfaces):
        next(a for a in policy["assignment"] if a["profile"] == detached)["profile"] = "aead"
    rejects(reassign, "detached AEAD capability assignment")
    def claim_clear(policy, _surfaces):
        policy["profile"][detached]["operations"]["open"]["partial_failure_policy"] = "clear-complete-secret-destination"
    rejects(claim_clear, "operation open information flow drifted")
    rejects(downgrade_operation(detached, "open"), "operation open information flow drifted")
    def claim_provider(policy, _surfaces):
        profile = policy["profile"][detached]
        profile["not_applicable"].remove("provider")
        profile["required"].append("provider")
    rejects(claim_provider, "detached AEAD borrowed-key")
    gmac = next(row for row in first["capabilities"] if row["id"] == "algorithm.gmac")
    assert gmac["owner"] == "0.29.1" and gmac["profile"] == "gmac"
    assert set(gmac["operations"]) == {"import-key", "generate-authenticator", "verify-authenticator"}
    assert gmac["operations"]["generate-authenticator"]["output_classification"] == "explicit-public-declassification"
    assert len(first["api_dimensions"]) == 22
    assert len(first["current_secret_owners"]) == 8
    assert len(first["registered_secret_owners"]) == 13
    ber = next(row for row in first["capabilities"] if row["id"] == "format.ber.framing")
    assert (ber["owner"], ber["profile"], ber["disposition"]) == ("0.34.7", "ber-framing", "implemented")
    assert set(ber["operations"]) == {"read-public-frame"}
    typed = next(row for row in first["capabilities"] if row["id"] == "format.ber.values")
    assert (typed["owner"], typed["profile"], typed["disposition"]) == ("0.34.8", "ber-reading", "implemented")
    assert set(typed["operations"]) == {"decode-public"}
    def claim_typed_writer(policy, _surfaces):
        profile = policy["profile"]["ber-reading"]
        profile["forbidden"].remove("export")
        profile["required"].append("export")
    rejects(claim_typed_writer, "BER reader cannot grant")
    def reassign_typed(policy, _surfaces):
        next(a for a in policy["assignment"] if a["profile"] == "ber-reading")["profile"] = "public-format"
    rejects(reassign_typed, "public BER reader assignment")
    cer = next(row for row in first["capabilities"] if row["id"] == "format.cer.reading")
    assert (cer["owner"], cer["profile"], cer["disposition"]) == ("0.35.0", "cer-reading", "implemented")
    assert set(cer["operations"]) == {"decode-public"}
    def claim_cer_writer(policy, _surfaces):
        profile = policy["profile"]["cer-reading"]
        profile["forbidden"].remove("export")
        profile["required"].append("export")
    rejects(claim_cer_writer, "CER reader cannot grant")
    def reassign_cer(policy, _surfaces):
        next(a for a in policy["assignment"] if a["profile"] == "cer-reading")["profile"] = "public-format"
    rejects(reassign_cer, "public CER reader assignment")
    def claim_ber_writer(policy, _surfaces):
        profile = policy["profile"]["ber-framing"]
        profile["forbidden"].remove("export")
        profile["required"].append("export")
    rejects(claim_ber_writer, "BER framing cannot grant")
    def reassign_ber(policy, _surfaces):
        next(a for a in policy["assignment"] if a["profile"] == "ber-framing")["profile"] = "public-format"
    rejects(reassign_ber, "public BER framing assignment")
    for codec, milestone in (("ber", "0.34.9"), ("cer", "0.35.1")):
        name = f"{codec}-writing"
        writer = next(row for row in first["capabilities"] if row["id"] == f"format.{codec}.writing")
        assert (writer["owner"], writer["profile"], writer["disposition"]) == (milestone, name, "implemented")
        assert writer["ordinary_hardened_separation"] == "required"
        assert {k: v["partial_failure_policy"] for k, v in writer["operations"].items()} == {
            "stream-public": "retire-and-discard-prefix", "encode-public": "unchanged-destination",
            "encode-secret": "clear-complete-secret-destination",
        }
        def claim_rollback(policy, _surfaces):
            operation = policy["profile"][name]["operations"]["stream-public"]
            operation["partial_failure_policy"] = "unchanged-destination"

        def remove_workspace(policy, _surfaces):
            record = next(o for o in policy["registered-secret-owner"] if o["capability"] == writer["id"])
            record["cleanup_bindings"].pop()

        rejects(claim_rollback, "operation stream-public information flow drifted")
        rejects(remove_workspace, "registered owner differs from compiler contract")
        rejects(lambda policy, _: policy["profile"][name]["operations"].pop("encode-secret"),
                f"{name} operation inventory drifted")
    der = next(row for row in first["capabilities"] if row["id"] == "format.der.framing")
    assert set(der["operations"]) == {"encode-public", "decode-public", "encode-secret"}
    assert der["api"]["ownership"]["owner"] == "0.34.5"
    assert der["ordinary_hardened_separation"] == "required"

    def remove_der(policy, _surfaces):
        policy["registered-secret-owner"].remove(der_owner(policy))

    def der_owner(policy):
        return next(r for r in policy["registered-secret-owner"] if r["capability"] == der["id"])

    rejects(remove_der, "composed secret-owner inventory is incomplete")
    for field in ("fields", "temporaries", "delegated_owners", "public_metadata"):
        rejects(lambda policy, _, key=field: der_owner(policy)[key].pop(),
                "registered owner differs from compiler contract")
    rejects(lambda policy, _: policy["profile"]["der-format"]["operations"].pop("encode-secret"),
            "der-format operation inventory drifted")
    rejects(lambda policy, _: policy["completion-overrides"][der["id"]].pop("cancellation"),
            "DER secret-output ownership requirements drifted")
    print("DER public operations and delegated secret-output owner reject seven contract changes")
    assert len(first["planned_secret_owners"]) == 73
    borrowed, = (r for r in first["planned_secret_owners"] if r["capability"] == aead["id"])
    assert borrowed["state"] == "planned" and aead["ordinary_hardened_separation"] == "required"
    assert set(borrowed["fields"]) == {"sender/receiver:borrowed-caller-key",
        "sender:public-nonce-prefix", "sender:public-counter-reservation"}
    assert set(borrowed["temporaries"]) == {"derived-poly1305-key:guarded-operation-storage",
        "authentication-state:delegated-poly1305-owner", "keystream:delegated-chacha20-owner",
        "plaintext-or-ciphertext:guarded-caller-scratch"}
    assert borrowed["operations"]["open"] == {"output_classification": "caller-owned-secret",
        "partial_failure_policy": "unchanged-destination", "verification": "before-output-release"}
    def erase_secret_inventory(policy, _surfaces):
        policy["profile"][detached]["secret_template"] = "none"
    rejects(erase_secret_inventory, "detached AEAD borrowed-key")
    def claim_owned_plaintext(policy, _surfaces):
        policy["secret-template"]["borrowed-aead-key"]["secret_output_classification"] = "typed-secret-owned"
    rejects(claim_owned_plaintext, "differs from secret template")
    assert len(first['development_secret_owners']) == 3
    development = first['development_secret_owners'][0]
    assert development['id'] == 'development.algorithm.aes128'
    assert development['state'] == 'development'
    assert development['variant'] == 'AES-128'
    assert development['lifecycle_scope'] != list(model.LIFECYCLE_EDGES)
    assert 'key-generation' in development['excluded_scope']
    assert any(row['id'] == 'planned.algorithm.aes' for row in first['planned_secret_owners'])
    assert not any(row['id'] == 'registered.algorithm.aes' for row in first['registered_secret_owners'])
    assert next(row for row in first['capabilities'] if row['id'] == 'algorithm.aes')['disposition'] == 'future-work'
    def remove_development(policy, _surfaces):
        policy['development-secret-owner'] = []
    rejects(remove_development, 'development secret-owner inventory')
    def duplicate_development(policy, _surfaces):
        policy['development-secret-owner'] *= 2
    rejects(duplicate_development, 'development secret-owner inventory')
    def promote_development(policy, _surfaces):
        policy['development-secret-owner'][0]['qualification'] = 'complete'
    rejects(promote_development, 'canonical scoped record')
    def wrong_development_core(policy, _surfaces):
        policy['development-secret-owner'][0]['delegated_owners'] = []
    rejects(wrong_development_core, 'canonical scoped record')
    print('AES-128 development owner remains separate from planned AES-family completion')
    assert all(len(row["api"]) == 22 for row in first["capabilities"])
    assert all(row["consumer_links"] for row in first["capabilities"])
    assert all(row["explicit_rejections"] == list(model.REJECTIONS) for row in first["capabilities"])
    assert all(row["residual_risks"] == list(model.RESIDUALS) for row in first["planned_secret_owners"])
    assert all(row["lifecycle_edges"] == list(model.LIFECYCLE_EDGES) for row in first["planned_secret_owners"])
    assert all(row["state"] == "planned" for row in first["planned_secret_owners"])
    assert all("symbol" not in row and "sanitization_symbol" not in row for row in first["planned_secret_owners"])
    assert [owner["id"] for owner in first["registered_secret_owners"]] == [
        "registered.algorithm.hkdf",
        "registered.algorithm.hmac",
        "registered.algorithm.kmac",
        "registered.algorithm.md5",
        "registered.algorithm.parallelhash",
        "registered.algorithm.sha1",
        "registered.algorithm.sha2",
        "registered.algorithm.sha3-shake",
        "registered.algorithm.sha512-t",
        "registered.algorithm.tuplehash",
        "registered.format.ber.writing",
        "registered.format.cer.writing",
        "registered.format.der.framing",
    ]
    assert first["capabilities"][0]["operations"]
    hashes = {row["id"]: row for row in first["capabilities"]}
    assert hashes["algorithm.sha2"]["api"]["bit-input"]["owner"] == "0.24.7"
    assert hashes["algorithm.sha2"]["api"]["ownership"]["owner"] == "0.24.8"
    for capability in ("algorithm.sha2", "algorithm.sha512-t"):
        for dimension in ("backend", "hosted-adapter"):
            assert hashes[capability]["api"][dimension]["owner"] == "0.24.33"
    assert hashes["algorithm.sha3-shake"]["api"]["bit-input"]["owner"] == "0.24.9"
    assert hashes["algorithm.sha3-shake"]["api"]["ownership"]["owner"] == "0.24.10"
    model.validate_cleanup(policy, model.ROOT, adapter_available=False)
    parser_rejects_comment_and_string_fabrication()
    rejects_registered_contract_mismatch()

    for mutator, expected in (
        (remove_assignment, "no API profile"),
        (remove_dimension, "API dimensions"),
        (forbid_hash_bits, "byte and bit input"),
        (remove_ownership, "hardened ownership"),
        (remove_field, "lacks fields or temporaries"),
        (remove_temporary, "lacks fields or temporaries"),
        (remove_edge, "lifecycle edges"),
        (replace_sanitizer, "mandatory cleanup symbol"),
        (remove_evidence, "lacks fields, temporaries, or evidence"),
        (remove_consumer, "exact consumer links"),
        (remove_rejection, "explicit unsafe or nonstandard rejections"),
        (remove_residual, "residual risks"),
        (change_source, "reviewed secret-state source changed"),
        (remove_surface, "semantic capability count"),
        (require_adapter, "optional adapter cannot be mandatory"),
        (fabricated_current_owner, "inventory is incomplete or duplicated"),
        (fabricated_sanitizer, "free Rust function is absent or duplicated"),
        (inconsistent_owner_fields, "owner fields differ from Rust struct"),
        (circular_registered_cleanup, "registered owner differs from compiler contract"),
        (registration_supplies_cleanup_expression, "fields drifted"),
        (duplicate_registered_coverage, "capability coverage is duplicated"),
        (downgrade_template, "differs from secret template"),
        (remove_operation, "operation inventory drifted"),
    ):
        rejects(mutator, expected)
    downgraded = 0
    for profile, operations in model.contracts.OPERATION_CONTRACTS.items():
        for operation, contract in operations.items():
            if contract[0] == "typed-secret-owned":
                rejects(
                    downgrade_operation(profile, operation),
                    f"operation {operation} information flow drifted",
                )
                downgraded += 1
    assert downgraded == 28
    print(
        "cryptographic API-profile policy rejects twenty-five structural "
        "regressions and twenty-eight secret-output downgrades"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
