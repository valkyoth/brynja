# v0.34.9 — Typed BER encoding and streaming output

**Internally tagged** at `f8afff97` after the [scoped review](../security/pentest/v0.34.9.md).
No crates.io publication. The standalone, unpublished
[BER crate](../crates/brynja-encoding-ber/README.md) now writes the type
and schema families it reads. It adds no BER option to DER, PKI or the
façade. Neither an allocation nor a third-party dependency is required.

## Choosing an output contract

| Need | Entry point | What success means |
| --- | --- | --- |
| Public framing | `BerFramePlan::measure`, `write_exact` | One complete frame, not a type check |
| Public typed buffer | `Schema::prepare`, `Document::write_exact` | Checked bytes committed to an exact destination |
| Public streaming | `StreamWriter::new` or `Schema::encoder` | Call `finish()` once; only the second route checks the schema |
| Private binary structures | `schema::secret::Destination::encode` | An opt-in clearing owner, not a public stream or document |

`Schema::encoded_len` sizes storage; it does not validate the value.
Preparation may modify staging memory, but a failed exact commit leaves the
final public destination unchanged. Definite lengths normally use the shortest
representation. Explicit wider lengths and indefinite constructed values
are available. Fragment boundaries, caller SET order, present defaults and
legal alternative contents can be retained. This is not a canonicalizer.

Public streams retry positive short writes. A failed operation retires the
writer. The sink may already have accepted a prefix; discard the **entire**
message after failure, cancellation or unwind. The typed stream uses
caller-retained bytes to validate the completed document.

The default-off `secret-output` feature uses `brynja-core` for binary
leaves and structures made from them. It excludes text, REAL, opaque
values and unknown additions. The destination clears on failure or owner
drop; transfer to a region transfers the clearing duty. Joined scratch
clears on exit, including recoverable unwind. Source storage stays with
the caller. Structure, lengths, segmentation, validation results and timing
must be public. This is not a private decoder, a constant-time guarantee,
or a claim about compiler copies, forgotten owners or aborts.

The review follow-up adds guarded `signed_into` and `unsigned_into` to
prepare minimal INTEGER contents in caller-provided clearing storage.
Normalization depends on leading bytes. Exact constraints compare all
equal-length bytes, and guarded enumeration checks charge the full table.
The private sizing and encoding operations cap `NODES` at 256. Applications
still need to budget stack space for their target.

## Verification

- [Clause map and test inventory](../assurance/ber-foundation/README.md):
  65 packaged BER reader tests, 36 writer tests and a separate library
  test for interrupted guarded initialization. The archive checks both
  Rust 1.90.0 and 1.100.1, including Cortex-M compilation, doctests,
  the 284 feature-inclusive DER library tests and both strict import paths.
  The external consumer compares all 256 BER BOOLEAN contents with DER's
  two canonical encodings.
- [Original hosted results](../assurance/der-foundation/v0.34.9-platforms.tsv)
  cover the code at `954f760d` **before** the review follow-up:
  187 tests per compiler and target across Linux x86-64, ARM64 and RV64,
  Apple Silicon, and Windows x86-64 MSVC in the dedicated host-CPU guest
  with VBS and Memory Integrity active. The 76 QEMU replays used the same
  ARM64 and RV64 binaries. In total: 190 distinct executables, 266 suite
  runs and 2,618 passing test executions.
- After the changes, the updated archive passed 190 tests per compiler on
  Linux x86-64 and under QEMU for Linux ARM64 and RV64. The BER suite
  also passed under QEMU for s390x on both compilers and i686 on 1.90.0.
  Windows MSVC and Apple Silicon were compile-checked, not rerun natively.
- On both compilers, the staged and streaming encoders matched pyasn1
  0.6.5 for 1,584 records each. Its decoder recovered the expected INTEGER,
  OBJECT IDENTIFIER and OCTET STRING fields without a remainder. This is
  a comparison for one SEQUENCE schema, not independent verification of
  all BER semantics. To repeat, [install the pinned test wheel](../assurance/ber-foundation/README.md#checks) and run:
  `python3 scripts/pki/check-der-consumer.py --require-complete --ber-interop`.

The owner-approved 2026-12-13 [NIST SP 800-90B page](https://csrc.nist.gov/pubs/sp/800/90/b/final)
metadata restoration matches the earlier visible text. The
[official PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90B.pdf)
still matches its pinned digest. No entropy rule or implementation changed.

Standalone BER acceptance remains at [v0.34.10](../docs/RELEASE_PLAN.md#v03410---complete-standalone-ber-public-codec-acceptance).
The hour-long DER, BER and CER checks are **deferred, not passed**, until
joint acceptance at v0.34.13. The full JIS C 6225:1979 CEX table remains
deferred until the standard is available; only the six explicitly selected
JAPAN/MARC commands are supported.
