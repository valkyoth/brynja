"""Only BER's opt-in binary writer delegates to the core region owners."""

ID = "registered.format.ber.writing"
RECORD = {
    "capability": "format.ber.writing",
    "milestone": "0.34.9",
    "feature": "secret-output",
    "symbol": "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Encoded",
    "destination_symbol": "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Destination",
    "fields": [
        "Destination.init:secret-region-initialization",
        "Destination.capacity:public",
        "Encoded.0:owned-secret-region",
        "Workspace.0:borrowed-joined-payload"
    ],
    "temporaries": [
        "sources:caller-owned-borrows",
        "header:public-tag-and-length",
        "children:references-and-public-metadata",
        "slots:references-and-public-metadata",
        "output:guarded-in-place",
        "integer-contents:guarded-prefix",
        "scratch:guarded-joined-payload"
    ],
    "public_metadata": [
        "lengths",
        "shape",
        "tags",
        "component-order",
        "fragment-boundaries",
        "unused-bit-counts",
        "constraint-and-discriminator-comparisons",
        "validation-result",
        "timing"
    ],
    "creation_bindings": [
        "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Input::signed_into",
        "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Input::unsigned_into",
        "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Destination::new",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::begin",
        "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Destination::encode",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::finish"
    ],
    "transfer_binding": "crates/brynja-encoding-ber/src/schema/secret.rs#brynja_encoding_ber::schema::secret::Encoded::into_region",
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
        "crates/brynja-encoding-ber/src/schema/secret.rs#Workspace::drop",
        "crates/brynja-encoding-ber/src/schema/secret.rs#Workspace::clear",
        "crates/brynja-core/src/secret_memory.rs#clear_owned_region"
    ],
    "evidence": [
        "crates/brynja-encoding-ber/tests/write_secret.rs",
        "scripts/pki/check-der-consumer.py",
        "scripts/pki/test-ber-framing.py"
    ],
    "storage": "caller-owned-exact",
    "output_classification": "typed-secret-owned",
    "partial_failure_policy": "clear-complete-secret-destination"
}

REVIEWED_PATHS = {
    "scripts/cryptography/ber_owner_contract.py",
    "crates/brynja-encoding-ber/Cargo.toml",
    *("crates/brynja-encoding-ber/src/" + path + ".rs" for path in (
        "lib", "writer", "stream", "schema", "schema/secret", "schema/write",
        "schema/write/plan", "schema/write/contents", "schema/read", "schema/read/level", "schema/read/string",
        "schema/associated", "schema/binding", "basic", "basic/numbers",
        "reader", "frame", "header", "limits",
    )),
    *RECORD["evidence"],
}


def validate_profile(policy, assignments):
    capability = RECORD["capability"]
    if {key for key, name in assignments.items() if name == "ber-writing"} != {capability}:
        raise ValueError("BER secret-output assignment drifted")
    profile = policy["profile"]["ber-writing"]
    required = {"operation-direction", "ownership", "cancellation", "export", "incremental-state"}
    if (profile["secret_template"] != "encoded-secret" or not required <= set(profile["required"])
            or capability in policy["completion-overrides"]):
        raise ValueError("BER secret-output ownership requirements drifted")


def validate_delegation(current):
    owners = {item["id"]: item for item in current}
    cleanup = set()
    for name in RECORD["delegated_owners"]:
        core = owners.get(name)
        if not core or core["sanitization_symbol"] != RECORD["sanitization_symbol"]:
            raise ValueError("BER requires both core region cleanup owners")
        cleanup.update(core["cleanup_callers"])
    if cleanup != set(RECORD["cleanup_callers"]):
        raise ValueError("BER core cleanup bindings drifted")
