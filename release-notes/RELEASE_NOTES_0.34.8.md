# v0.34.8 — Typed and schema-aware BER decoding

**Internal candidate for review.** No publication, new façade feature, change
to the PKI import path or BER option in DER. This milestone reads **public**
bytes. It does not write BER, manage secret output, implement CER, authenticate
a message or interpret an arbitrary ASN.1 module.

## Choosing the API

| Input contract | Reader | Result |
| --- | --- | --- |
| Find one frame | `Reader` or free `decode_exact` | Original ranges only; contents are opaque |
| One known basic type | `BasicType::decode_exact` | Checked value, original encoding and logical payload |
| Trusted schema and a complete slice | `Schema::decode_exact` | Document with semantic nodes and exact ranges |
| Trusted schema across chunks | `Schema::decoder`, `feed`, `finish` | Document only on successful end-of-input; caller provides retained bytes |

The [BER README](../crates/brynja-encoding-ber/README.md) shows the storage
and work limits. Schema nodes reference the received document. Joining a
fragmented value does not replace its encoding. A missing DEFAULT does not
create a node. On error there is no document; caller buffers are not
transactional or secret-clearing storage.

Review changes: GeneralizedTime rejects hour 24 even at reduced precision.
Explicit ISO 2022 shift lists are enforced. The new extensible constructors
preserve unrecognized TLVs as opaque nodes. Ordinary schemas stay closed.
Extensible SEQUENCE and SET reject required additions at schema construction.
Use optional or defaulted additions and check version-specific requirements
after decoding. Required root fields are unchanged.
`Schema::bind_open_table` selects a value from a caller-supplied table only
after checking the discriminator in that SEQUENCE.

The [clause map](../assurance/ber-foundation/README.md) connects each type
family to the applicable rules and tests. The schema chooses the allowed
alternatives, including legacy strings, tags and open types. BIT STRING can
have ignored padding bits, TRUE need not be FF, and a SET does not have to
arrive in DER order. A successful BER decode is not a DER check. Validate the
exact bytes under the protocol's required transfer syntax.

## Shared rules and limits

- The dependency-free [ASN.1 foundation](../crates/brynja-encoding-asn1)
  shares time grammar and registered control handling. The DER adapter retains
  canonical spelling and state-selection rules. Both codecs remain `no_std`.
- Tags fit `u64`; lengths and offsets fit `usize`. Checked conversions may
  reject a value wider than the requested numeric representation. Time
  precision and offsets are preserved; era selection and clock interpretation
  belong to the application.
- Character validation is not display sanitization. The agreed JAPAN/MARC
  profile supports six IR 74 CEX commands. Other commands remain unavailable
  pending the JIS C 6225:1979 tables. An identifier alone cannot opt in.

## Reproduction and evidence

- `python3 scripts/pki/test-ber-framing.py` checks the inventory and isolation.
  The [65 packaged tests](../crates/brynja-encoding-ber/tests) include
  alternate encodings, field membership, exact spans, every split of a
  nested document, malformed fragments, explicit end-of-input and limits.
- `python3 scripts/pki/check-der-consumer.py --require-complete` checks
  offline packages on Rust 1.90.0 and 1.100.1, including Cortex-M compilation,
  both strict entry points and the original 284 feature-inclusive DER library
  tests. Added consumer tests distinguish valid BER from DER in the same graph.
- The [platform record](../assurance/der-foundation/v0.34.8-platforms.tsv)
  predates the review fixes and has 150 tests per compiler and execution
  target. It is not evidence for the updated decoder. Native Linux x86-64, ARM64
  and RV64, Apple Silicon and Windows x86-64 MSVC (host CPU guest, VBS and
  Memory Integrity running) account for 140 executables. The 56 Linux QEMU
  replays use the same ARM64 and RV64 executable digests.
- The 32-bit i686 musl build ran 377 ASN.1, BER, DER and PKI tests under
  QEMU on Rust 1.90.0. s390x was compile-checked, not executed. The two
  existing Kani harnesses for short DER numeric normalization also passed;
  they do not prove the BER decoder. The crate README fixtures ran 90
  examples on each compiler.

The workspace cleanup split 21 oversized files. Push CI and the final gate now
run the same [500-line check](../scripts/repository/check-source-size.py) as
the manual workspace validator. The DER changes move test fixtures only; the
platform results above precede that move. AES architecture selection moved
into a private module. The retained Poly1305 replay does not enable that
module and is not a new native run.

The 2026-12-13 owner-approved metadata refresh covers only the
[NIST SP 800-90B landing page](https://csrc.nist.gov/pubs/sp/800/90/b/final).
The visible-text digest changed; the separately downloaded
[January 2018 PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90B.pdf)
still matches the pinned document. Neither the edition nor entropy rules changed.

The [owner-supplied retest](../security/pentest/v0.34.8.md) passed for
`3a860232`. Separately, the owner deferred the DER campaign evidence for
internal v0.34.8 and v0.34.9 until joint acceptance at v0.34.10. This is
**deferred, not passed**: the older results predate the shared code.
DER regression and package checks remain mandatory.
[v0.34.9 and v0.34.10](../docs/RELEASE_PLAN.md#v0349---ber-typed-encoding-and-streaming-output)
own writing and joint DER/BER acceptance respectively.
