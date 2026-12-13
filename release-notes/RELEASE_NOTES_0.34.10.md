# v0.34.10 — Standalone BER public codec acceptance

**Internal candidate awaiting review.** No release tag or crates.io upload is
authorized by this record. The standalone codec and the façade features
below are available in this checkout, not in the published v0.30.6 façade.

## Which import to use

- Select `ber` on `brynja` and import `brynja::ber`. Select
  `ber-secret-output` instead to add guarded binary output.
- For the smallest graph, use `brynja-encoding-ber` directly. Its only
  normal dependency with no features is `brynja-encoding-asn1`. Its
  `secret-output` feature adds `brynja-core`.
- Both façade features are off by default. BER is not a fallback for
  strict DER. PKI still uses DER, even when both codecs are present.
  See the [examples and limits](../crates/brynja-encoding-ber/README.md).

The new façade path re-exports the standalone implementation. It does not
change which encodings the [reader](RELEASE_NOTES_0.34.8.md) accepts or
which forms the [writer](RELEASE_NOTES_0.34.9.md) can emit. Preserve
received spans when a protocol needs the original bytes. Unknown additions
and opaque CHOICE arms are not validated protocol values.

Public streaming output can reach a sink before final validation. Discard
the **entire** message unless `finish()` succeeds. Use staged output for
an exact commit. Decoding and public workspaces are for public data only.
The optional guarded path is a binary output profile, not a secret decoder.
Named-bit checks can reveal the last set bit. Integer normalization can
reveal significant width. Neither operation promises constant timing.

The review follow-up adds `Temporal::utc_date` to recheck a UTCTime date
when the protocol supplies the century. It also adds `Document::children`
to visit immediate children in received order with a single scan. These
lookups are outside the decode budget.

## Evidence

- [Clause inventory](../assurance/ber-foundation/README.md) and
  [external examples](../assurance/ber-foundation/ACCEPTANCE.md): 61
  paired examples per route cover 35 assigned universal numbers and
  schema-directed forms. Each checks exact received bytes, every split,
  truncated prefixes, semantic results, sizing and an exact-buffer commit.
  A separate Python model checks the emitted public encodings.
- Both gated consumers now require the pinned pyasn1 0.6.5 comparison.
  It matched 23 forms exactly
  and recovered the expected values for four alternative forms on each
  route. A separate three-field schema matched 1,584 records per compiler
  with staged and streamed output. These are finite interoperability
  comparisons, not independent verification of the full standard.
- Rust **1.90.0 and 1.100.1**: offline archive checks, Cortex-M builds,
  101 BER reader/writer cases, guarded initialization on unwind, the
  shared ASN.1 cases and strict DER/PKI regressions. The four additional
  BER routes run 13, 15, 14 and 16 cases respectively. The default
  façade build has no active BER dependency.
- [Hosted results](../assurance/der-foundation/v0.34.10-platforms.tsv)
  before the review follow-up:
  23 suites and 248 cases per compiler and target. Linux x86-64, ARM64
  and RV64, Apple Silicon and Windows x86-64 MSVC all passed. The dedicated
  Windows guest used the host CPU with VBS and Memory Integrity running;
  this was not enclave execution. ARM64 and RV64 were also replayed under
  QEMU with the same executable hashes. Total: **230 distinct executables,
  322 suite runs and 3,472 passing test executions**. See the
  [replay instructions](../assurance/der-foundation/README.md#replaying-the-packaged-platform-checks).
- Outside those totals, the public and guarded cases in `direct-secret`
  and `facade-secret` also passed under QEMU on big-endian s390x with
  both compilers and 32-bit i686 musl on Rust 1.90.0 (93 executions).
  These are extra portability checks, not native platform results.
- After the review follow-up, both packaged bundles passed all 248 cases
  per compiler on native Linux x86-64 and under QEMU on Linux ARM64 and
  RV64 (1,488 test executions). Windows x86-64 MSVC was cross-linked and
  macOS ARM64 was compile-checked. Neither was rerun natively.

## Boundaries

This is portable Rust, without a hardware acceleration or certification
claim. CMS remains responsible for its schemas, cross-structure selectors,
authenticated bytes and DER-only subobjects. A BER open table binds a
selector and value in one SEQUENCE only. No ASN.1 compiler, automatic
normalization, syntax negotiation or general CER implementation is included.

Only six JAPAN/MARC controls are available under the explicit agreement.
The full JIS C 6225:1979 CEX command and operand table remains deferred
until the standard is available. The owner explicitly moved the bounded
BER campaign and the joint hour-long DER, BER and CER runs to v0.34.13.
Both are **deferred, not passed**. Neither the deterministic examples nor
the runner's unit tests are campaign results.
