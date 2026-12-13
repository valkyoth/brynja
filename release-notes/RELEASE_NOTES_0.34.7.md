# v0.34.7 — BER framing and shared ASN.1 primitives

**Internal candidate awaiting GitHub checks.** No registry uploads or new façade
features. No typed BER reader, writer, CER, CMS or certificate validation.
The [clause map](../assurance/ber-foundation/README.md) lists implemented
rules and the outstanding v0.34.8–10 work.

**Deferred, not passed:** the v0.34.6 DER campaign predates the shared
ASN.1 extraction. The owner deferred fresh DER campaign evidence for this
internal milestone only. The DER regression suite remains required.
[v0.34.10](../docs/RELEASE_PLAN.md#v03410---complete-standalone-ber-public-codec-acceptance)
requires current results for both DER and BER on the same candidate.

## Choose a boundary

| Package | Operations and policy |
| --- | --- |
| [brynja-encoding-ber](../crates/brynja-encoding-ber/README.md) | `decode_exact` for one complete frame; `Reader::feed`, `next_event` and `finish` for fragmented input. Accepts padded definite lengths and matched indefinite constructed frames. |
| [brynja-encoding-asn1](../crates/brynja-encoding-asn1/README.md) | Dependency-free `no_std` identifiers, signed minimality, OID group and IRI checks, transfer alphabets, scalar checks, ISO 2022 charts, shared operands and work ceilings. No tag-based type selection. |
| [brynja-encoding-der](../crates/brynja-encoding-der/README.md) | Same public types, features and strict wire policy as v0.34.6. Retains canonical length, value, ordering and registration choices, schema and guarded output. PKI depends only on DER. |

BER returns offsets, not copies. Keep the original input. Drain each chunk
before supplying another. Events are provisional until the whole document
has been consumed and `finish()` succeeds. One reader accounts for input
octets, open constructed depth, nodes and bytes-plus-nodes work. Primitive
contents are opaque; only a constructed indefinite parent consumes an EOC.
Malformed input, truncation and resource limits have distinct errors.
The implementation bounds tag numbers to `u64` and extents to `usize`.

Both codecs can use the same repertoire data without sharing DER-specific
invocation policy. The six optional JAPAN/MARC controls remain the only
supported IR 74 CEX commands. The full JIS C 6225:1979 table is still
unavailable. The BER reader does not interpret any character set.

## Reproduction and evidence

- `python3 scripts/pki/test-ber-framing.py` checks the clause inventory,
  dependency boundaries and package-test membership.
- `python3 scripts/pki/check-der-consumer.py --require-complete` uses five
  isolated archives, Rust 1.90.0 and 1.100.1, and Cortex-M checks. It runs
  the new packages individually, then makes BER-only and strict DER/PKI
  decisions in the same graph. All 284 feature-inclusive DER library test
  names are checked against the previous tag (273 without secret output).
- [BER tests](../crates/brynja-encoding-ber/tests/framing.rs) cover all
  two-octet inputs, the 126 legal long-form widths, split headers and EOCs,
  243 mixed five-level trees, exact limits and one-short budgets.
- The [hosted replay](../assurance/der-foundation/v0.34.7-platforms.tsv)
  at the original candidate (`b3678da0`) records 36 combined consumer tests, 23 tests each via DER and PKI,
  12 BER tests and 5 shared tests per compiler and execution target.
  Linux x86-64, ARM64 and RV64, Apple Silicon and host-CPU Windows MSVC
  (VBS and Memory Integrity running) account for 70 executables. The 28
  QEMU runs match the ARM64 and RV64 native executable digests.
- The follow-up separates codec internals from the documented ASN.1 API,
  names both OID widths and the legacy scalar check, and documents BER
  stack use. The five-platform table is not a rerun of these changes.
  The updated all-feature codec and PKI suites passed under 32-bit i686
  emulation on Rust 1.90.0 (328 tests, not native hardware).
- The two existing bounded Kani normalization proofs passed. They are
  **not** proofs of the BER state machine. Historical v0.34.6 campaigns
  do not count as runs on refactored sources.
- [Standards metadata](../standards/review-2026-12-13.md) records the
  DNS and TLS changes separately; no protocol behavior changed.

These checks are project evidence, not independent review or release approval.
