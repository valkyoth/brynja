# v0.34.2 — Canonical DER basic value codecs (in development)

The standalone DER crate now reads and writes BOOLEAN, INTEGER, ENUMERATED,
NULL, unnamed BIT STRING, OCTET STRING, OBJECT IDENTIFIER and RELATIVE-OID.
The caller supplies limits, chooses the expected universal type and owns
the exact destination. Reading rejects trailing data and noncanonical input.
An explicit signed INTEGER constructor can remove redundant sign octets.
The unsigned constructor accepts a nonempty big-endian magnitude, applying
the required positive sign in public caller workspace. On error it leaves
that workspace untouched; neither constructor validates a PKI schema.
OID groups may exceed 64 bits; the older PKI arc iterator keeps its bound.
No new dependency, schema checker, secret serializer or BER mode was added.

## Reproduce the checks

- `python3 scripts/pki/check-der-consumer.py` tests the unpacked crate and
  an external consumer on Rust 1.90.0 and 1.100.1, and compiles that consumer
  for Cortex-M. Both passed on Linux x86-64.
- The [shipped tests](../crates/brynja-encoding-der/src/asn1/basic/tests.rs)
  use literal wire bytes in both directions, malformed encodings, exact
  destination checks, a 71-bit OID group and all 65,536 two-byte contents.
  Rules: X.690 §§8.2–8.8, 8.19–8.20 and §§10–11, using the
  [pinned ITU editions](../assurance/der-foundation/README.md#reviewed-sources-and-rights).
- `cargo kani -p brynja-encoding-der --harness two_octet_budget_and_normalization`
  passed for every two-byte input and caller octet ceiling: signed normalization
  preserves the value and RELATIVE-OID admission matches a separate two-byte rule.
  The registered `der/basic-normalization-proofs` check also covers every
  three-byte signed and unsigned normalization against independent numeric ranges.
  These proofs do not cover arbitrary lengths. The ordinary package gate
  checks the proof source pins; it does not run the solver on every push.

The [platform record](../assurance/der-foundation/v0.34.2-platforms.tsv)
records the **pre-pentest** candidate at `772bfacc`: 57 packaged cases per
compiler on Linux x86-64, Apple Silicon,
native Linux ARM64 and RV64, and the Windows x86-64 MSVC guest under KVM.
Both Linux ARM64 and RV64 also passed under QEMU user-mode emulation.
Both native replays used the same executable hashes as their emulated runs.
The Windows runs matched the staged executable hashes; the dedicated guest's
identity, running VBS and Memory Integrity were checked before the replay.
See the [pentest disposition](../security/pentest/v0.34.2.md) for what was
retested after the unsigned constructor was added. Those earlier binary
hashes are not evidence for the changed code. The scoped external retest
and final release gate remain open.
There is no tag or registry publication for this candidate.
