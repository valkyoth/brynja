# v0.35.1 — Canonical CER writing and streaming output

Internal candidate for review. This is not a registry release or
authorization to tag. The [standalone CER crate](../crates/brynja-encoding-cer/README.md)
is unpublished. Its public path remains allocation-free, `no_std` and
dependent only on shared ASN.1. No CER façade feature or change to
BER, DER or PKI acceptance.

## Choosing an output route

| Need | Entry point | Failure contract |
| --- | --- | --- |
| Frame already encoded contents | `CerFramePlan::measure`, `write_exact` | Framing only; destination unchanged on error |
| Public basic value or structured document | `encoded_len`, `prepare`, `write_exact` | Staging and scratch may change. The final destination is exact and transactional. |
| Public stream | `Schema::encoder`, `sequence_writer`, or a prepared value's `write_to` | Discard the message if incomplete. No rollback of an accepted prefix. |
| Binary structures requiring cleanup | `schema::secret::Destination` with `secret-output` | Entire destination cleared on failure or cancellation. Successful output stays in an owner. |

Use a trusted schema, not a received tag, to choose types. Sizing alone
is not validation. Typed staging checks the complete result and child
boundaries before commit. The writer emits minimal primitive lengths and
indefinite constructed forms, omits equal DEFAULTs, orders SET by the
lowest possible tag of each component and sorts SET OF by full CER
encodings. Supply sorting indices, slots and joined-payload scratch.
Keep complete child encodings available when constructing a parent.

For a known-length payload, input chunk sizes never choose segment sizes.
BIT STRING counts its unused-bit octet in the 1,000-octet limit. Ordered
children can be checked one at a time; sort-dependent parents need staging.
Short sink writes are retried while making progress. Failed or finished
stream writers cannot be resumed.

The guarded route adds only `brynja-core`. It supports binary leaves,
integer normalization into guarded storage, mixed public and private
children and an explicit handoff to an owned region. The caller retains
the original inputs. Joined scratch is cleared on exit. This is not a
secret decoder or a constant-time guarantee. Length, structure, sorting
and comparison costs must be safe to disclose. Cleanup cannot cover
aborts, forgotten owners, registers, spills or caller copies.

## Verification and limits

- [Clause map and reproduction](../assurance/cer-foundation/README.md):
  fixed answers for basic values, tagging, defaults, open and associated
  types, string boundaries, ordering, interrupted output and cleanup.
- Offline packages on Rust 1.90.0 and 1.100.1: 68 public cases and 74
  with guarded output in debug and release, both README examples and
  Cortex-M compile checks for each configuration.
- [Platform results](../assurance/cer-foundation/v0.35.1-platforms.tsv):
  74 optimized cases per compiler on Linux x86-64, ARM64 and RV64,
  Apple Silicon and Windows x86-64 MSVC in the Brynja VBS guest. Additional
  Linux ARM64 and RV64 QEMU-user runs used the same binaries as hardware.
- The six agreed JAPAN/MARC CEX commands remain the limit pending review
  of JIS C 6225:1979. No private-key format, signing, CMS or certificate
  semantics are implied.
- These results are first-party conformance evidence. The bounded BER
  check and joint hour-long DER/BER/CER runs are deferred, **not passed**,
  and due at v0.35.2. This is the last eligible internal deferral.
  The next registry checkpoint is v0.35.3.
