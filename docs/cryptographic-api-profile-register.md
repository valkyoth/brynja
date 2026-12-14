# Cryptographic API Profile And Secret-State Register

Generated from the reviewed policy and semantic standards surfaces. Do not edit by hand.

- Capabilities: **143**
- API dimensions per capability: **22**
- Current secret owners: **8**
- Registered capability owners: **13**
- Development-only variant owners: **3**
- Planned secret owners: **73**

## Profile Coverage

| Profile | Capabilities |
| --- | ---: |
| `aead` | 1 |
| `aead-detached-borrowed` | 1 |
| `asn1-types` | 1 |
| `asymmetric` | 6 |
| `ber-framing` | 1 |
| `ber-reading` | 1 |
| `ber-writing` | 1 |
| `cer-reading` | 1 |
| `cer-writing` | 1 |
| `der-format` | 1 |
| `fixed-hash` | 3 |
| `general-sha512-t` | 1 |
| `gmac` | 1 |
| `hash-xof-family` | 3 |
| `keyed-construction` | 5 |
| `poly1305` | 1 |
| `protocol` | 23 |
| `public-component` | 42 |
| `public-format` | 7 |
| `rejected` | 4 |
| `secret-component` | 34 |
| `secret-format` | 1 |
| `symmetric-cipher` | 2 |
| `test-secret-support` | 1 |

## Implementation Dispositions

| Disposition | Capabilities |
| --- | ---: |
| `future-work` | 112 |
| `implemented` | 26 |
| `intentionally-rejected` | 1 |
| `legacy-only` | 3 |
| `safely-ignored` | 1 |

Every capability classifies every API dimension and binds an owner milestone.
Secret owners enumerate fields, temporaries, lifecycle edges, cleanup contracts,
output handling, evidence, and residual risks. Ordinary state never implies hardened
ownership. The optional sanitization adapter cannot replace mandatory core cleanup or
enter the FIPS graph. HMAC registers transitive inner/outer hash ownership and
consuming handoffs, not an invented Engine destructor. Its existing emitted-code
checks remain separate from the direct-destructor MIR checks. Registration is
not native release qualification, independent review or whole-frame erasure.

## Explicit Compatibility Profiles

These profiles are separate owners of an existing capability, not modern
algorithm admission or an extension of the strict facade. Compiler-driver
registration is not an execution receipt or independent qualification.

| Capability | Profile | Route | Storage | Qualification |
| --- | --- | --- | --- | --- |
| `algorithm.hkdf` | `legacy-sha1` | `portable` | caller-backed-clearing-regions | side-channel-qualification-and-independent-review-pending |
| `algorithm.hmac` | `legacy-sha1-md5` | `portable` | transitive-fixed-owned-memory-not-residency | scoped-release-reconciliation-and-independent-review-pending |
| `algorithm.hmac` | `legacy-sha1-md5` | `sha1-execution` | borrowed-hardened-workspace | scoped-release-reconciliation-and-independent-review-pending |
| `algorithm.hmac` | `legacy-sha1-md5` | `md5-batch` | borrowed-hardened-workspace-and-owned-rows | scoped-release-reconciliation-and-independent-review-pending |
| `algorithm.hmac` | `legacy-sha1-md5` | `strict_execution` | Linux-protected-mappings-and-worker-stack | scoped-release-reconciliation-and-independent-review-pending |
| `algorithm.hmac` | `legacy-sha1-md5` | `macos_resident` | Apple-Silicon-resident-mappings-and-worker-stack-not-dump-exclusion | scoped-release-reconciliation-and-independent-review-pending |

## Development-only Variant Owners

These records inventory existing partial implementations. They do not complete
their planned algorithm families or grant deployment qualification. Lifecycle
and operation scope is explicit in each JSON record; unsupported generation,
cancellation, modes and backends are not inferred from a family profile.

| Variant | Family | Owner | Scope | Qualification |
| --- | --- | --- | --- | --- |
| AES-128 | `algorithm.aes` | `crates/brynja-cipher-aes/src/aes.rs#Aes128Key` | bounded-dispatch-x86_64-rust-1.90.0-and-1.99.1-abort-and-unwind | development-only-family-incomplete-side-channel-and-independent-review-pending |
| AES-192 | `algorithm.aes` | `crates/brynja-cipher-aes/src/aes/wide.rs#Aes192Key` | bounded-owner-and-operation-scratch-dispatch-x86_64-rust-1.90.0-and-1.99.1-abort-and-unwind-not-whole-frame-or-timing | development-only-v0.27.1-in-progress-independent-review-pending |
| AES-256 | `algorithm.aes` | `crates/brynja-cipher-aes/src/aes/wide.rs#Aes256Key` | bounded-owner-and-operation-scratch-dispatch-x86_64-rust-1.90.0-and-1.99.1-abort-and-unwind-not-whole-frame-or-timing | development-only-v0.27.1-in-progress-independent-review-pending |
