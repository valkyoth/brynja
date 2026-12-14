"""Only CER's opt-in binary writer delegates to the core region owners."""

ID = "registered.format.cer.writing"
RECORD = {
    "capability": "format.cer.writing",
    "milestone": "0.35.1",
    "feature": "secret-output",
    "symbol": "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Encoded",
    "destination_symbol": "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Destination",
    "fields": [
        "Destination.init:secret-region-initialization",
        "Destination.capacity:public",
        "Encoded.0:owned-secret-region",
        "Guard.0:borrowed-workspace",
        "Difference.0:secret-comparison-byte"
    ],
    "temporaries": [
        "sources:caller-owned-borrows",
        "header:public-tag-and-length",
        "children:references-and-public-metadata",
        "slots:references-and-public-metadata",
        "output:guarded-in-place",
        "integer-contents:guarded-prefix",
        "scratch:guarded-joined-payload",
        "order:public-child-indices"
    ],
    "public_metadata": [
        "lengths",
        "shape",
        "tags",
        "component-order",
        "comparison-prefix-length",
        "fragment-boundaries",
        "unused-bit-counts",
        "constraint-and-discriminator-comparisons",
        "validation-result",
        "timing"
    ],
    "creation_bindings": [
        "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Input::signed_into",
        "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Input::unsigned_into",
        "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Destination::new",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::begin",
        "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Destination::encode",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::finish"
    ],
    "transfer_binding": "crates/brynja-encoding-cer/src/schema/secret.rs#brynja_encoding_cer::schema::secret::Encoded::into_region",
    "delegated_owners": [
        "core.secret-region-initialization",
        "core.owned-secret-region"
    ],
    "sanitization_symbol": "crates/brynja-core/src/secret_memory_volatile.rs#zeroize_region_volatile",
    "cleanup_callers": [
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::drop",
        "crates/brynja-core/src/secret_memory.rs#OwnedSecretRegion::drop",
        "crates/brynja-core/src/secret_memory.rs#OwnedSecretRegion::clear"
    ],
    "cleanup_bindings": [
        "crates/brynja-encoding-cer/src/schema/secret.rs#Guard::drop",
        "crates/brynja-encoding-cer/src/schema/secret.rs#Guard::clear",
        "crates/brynja-encoding-cer/src/schema/secret.rs#Difference::drop",
        "crates/brynja-core/src/secret_memory.rs#clear_owned_region"
    ],
    "evidence": [
        "crates/brynja-encoding-cer/tests/write_secret.rs",
        "scripts/pki/check-cer-consumer.py",
        "scripts/pki/cer_matrix.py",
        "scripts/pki/test-cer-reader.py"
    ],
    "storage": "caller-owned-exact",
    "output_classification": "typed-secret-owned",
    "partial_failure_policy": "clear-complete-secret-destination"
}

REVIEWED_PATHS = {
    "scripts/cryptography/cer_owner_contract.py",
    "crates/brynja-encoding-cer/Cargo.toml",
    *("crates/brynja-encoding-cer/src/" + path + ".rs" for path in (
        "lib", "writer", "writer/scalar", "schema", "schema/choice", "schema/secret",
        "schema/stream", "schema/stream/sequence", "schema/write", "schema/write/plan",
        "schema/write/order", "schema/write/contents", "schema/read", "schema/read/document",
        "schema/read/level", "schema/read/string", "schema/associated", "schema/binding",
        "basic", "basic/numbers", "basic/registered", "basic/real", "basic/time",
        "reader", "frame", "limits",
    )),
    *RECORD["evidence"],
}


def validate_profile(policy, assignments):
    capability = RECORD["capability"]
    if {key for key, name in assignments.items() if name == "cer-writing"} != {capability}:
        raise ValueError("CER secret-output assignment drifted")
    profile = policy["profile"]["cer-writing"]
    required = {"operation-direction", "ownership", "cancellation", "export", "incremental-state"}
    if (profile["secret_template"] != "encoded-secret" or not required <= set(profile["required"])
            or capability in policy["completion-overrides"]):
        raise ValueError("CER secret-output ownership requirements drifted")


def validate_delegation(current):
    owners = {item["id"]: item for item in current}
    cleanup = set()
    for name in RECORD["delegated_owners"]:
        core = owners.get(name)
        if not core or core["sanitization_symbol"] != RECORD["sanitization_symbol"]:
            raise ValueError("CER requires both core region cleanup owners")
        cleanup.update(core["cleanup_callers"])
    if cleanup != set(RECORD["cleanup_callers"]):
        raise ValueError("CER core cleanup bindings drifted")
