"""DER's opt-in output delegates both phases to existing core region owners."""

ID = "registered.format.der.framing"
RECORD = {
    "capability": "format.der.framing",
    "milestone": "0.34.5",
    "feature": "secret-output",
    "symbol": "crates/brynja-encoding-der/src/schema/secret.rs#brynja_encoding_der::schema::secret::Encoded",
    "destination_symbol": "crates/brynja-encoding-der/src/schema/secret.rs#brynja_encoding_der::schema::secret::Destination",
    "fields": [
        "Destination.init:secret-region-initialization",
        "Destination.capacity:public",
        "Encoded.0:owned-secret-region"
    ],
    "temporaries": [
        "source:caller-owned-borrow",
        "header:public-tag-and-length",
        "order:references-and-public-metadata",
        "slots:references-and-public-metadata",
        "output:guarded-in-place-no-byte-staging"
    ],
    "public_metadata": [
        "lengths",
        "shape",
        "tags",
        "default-equality-and-omission",
        "set-of-order-and-common-prefix",
        "exact-contents-and-enumeration-comparisons",
        "validation-result"
    ],
    "creation_bindings": [
        "crates/brynja-encoding-der/src/schema/secret.rs#brynja_encoding_der::schema::secret::Destination::new",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::begin",
        "crates/brynja-encoding-der/src/schema/secret.rs#brynja_encoding_der::schema::secret::Destination::encode",
        "crates/brynja-core/src/secret_memory.rs#SecretRegionInitialization::finish"
    ],
    "transfer_binding": "crates/brynja-encoding-der/src/schema/secret.rs#brynja_encoding_der::schema::secret::Encoded::into_region",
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
    "evidence": [
        "crates/brynja-encoding-der/src/schema/secret/tests.rs",
        "assurance/der-foundation/consumer/src/secret.rs",
        "assurance/der-foundation/ownership/src/lib.rs",
        "scripts/pki/check-der-cleanup.py",
        "scripts/pki/check-der-consumer.py"
    ],
    "storage": "caller-owned-exact",
    "output_classification": "typed-secret-owned",
    "partial_failure_policy": "clear-complete-secret-destination"
}

REVIEWED_PATHS = {
    "scripts/cryptography/der_owner_contract.py",
    "crates/brynja-encoding-der/Cargo.toml",
    "crates/brynja-encoding-der/src/lib.rs",
    "crates/brynja-encoding-der/src/schema.rs",
    "crates/brynja-encoding-der/src/schema/secret.rs",
    "crates/brynja-encoding-der/src/schema/read.rs",
    "crates/brynja-encoding-der/src/schema/write.rs",
    "assurance/der-foundation/ownership/Cargo.toml",
    "assurance/der-foundation/ownership/Cargo.lock",
    *RECORD["evidence"],
}


def validate_profile(policy, assignments):
    capability = RECORD["capability"]
    if {key for key, name in assignments.items() if name == "der-format"} != {capability}:
        raise ValueError("DER secret-output assignment drifted")
    profile = policy["profile"]["der-format"]
    dimensions = {"operation-direction", "ownership", "cancellation", "export"}
    if (profile["secret_template"] != "encoded-secret"
            or not dimensions <= set(profile["required"])
            or policy["completion-overrides"].get(capability) != dict.fromkeys(dimensions, RECORD["milestone"])):
        raise ValueError("DER secret-output ownership requirements drifted")


def validate_delegation(current):
    owners = {item["id"]: item for item in current}
    cleanup = set()
    for name in RECORD["delegated_owners"]:
        core = owners.get(name)
        if not core or core["sanitization_symbol"] != RECORD["sanitization_symbol"]:
            raise ValueError("DER requires both core region cleanup owners")
        cleanup.update(core["cleanup_callers"])
    if cleanup != set(RECORD["cleanup_callers"]):
        raise ValueError("DER core cleanup bindings drifted")
