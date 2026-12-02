# v0.34.0 — DER ownership and type-coverage foundation (in development)

The first checkpoint records what callers of `brynja-pki` can observe today,
before moving any implementation. No production code, package version, or
dependency changed in this checkpoint.

Run `python3 scripts/pki/check-der-consumer.py` from the checkout. The runner
packages PKI and core, then builds an isolated consumer offline. Cargo metadata
must resolve both libraries to the unpacked archives. The original 14 framing
and 9 typed-value tests are copied unmodified from the checkout: the PKI
archive does not ship those tests. Two additional consumer tests establish:

- The empty-content result for each primitive universal tag number 0–36
  plus 37 as an unassigned example. A framing error, malformed content for a
  known type and a type outside the primitive decoder are distinct outcomes.
- Framing preserves the original borrowed encoding. A well-framed SEQUENCE
  does not validate a child's BOOLEAN value, a context-specific tag does not
  imply a universal type, and SET and SET OF require different schema choices.

All 25 tests passed on Linux x86-64 on Rust 1.90.0 and 1.100.1, and the
`no_std` consumer compiled for Cortex-M on both. This is the **before-move**
baseline, not a result for a new leaf or for other hosted platforms.
Three separate scratch builds of the unpacked PKI library (Rust 1.100.1)
confirmed the new tests fail if unsupported tags become accepted, BOOLEAN
TRUE accepts the noncanonical contents 01, or the encoded-byte accessor
returns only the contents and loses the header.

## Remaining for v0.34.0

1. Move the reader and typed values into `brynja-encoding-der`; re-export the
   same types from PKI. Replay this fixture through both archive routes and
   verify type identity and the dependency direction.
2. Freeze the type/rule inventory, limits and codec profiles against admitted
   authorities. The [ITU X.690 catalog](https://www.itu.int/rec/T-REC-X.690)
   identifies the February 2021 edition and September 2021 Erratum 1; both are
   already pinned by the project. The [ITU X.680 catalog](https://www.itu.int/rec/T-REC-X.680)
   identifies the basic notation edition. A catalog link is not a reviewed
   content pin or redistribution permission; X.680 admission remains open.
3. Check both public import paths on the hosted matrix, run the hostile-codec
   review, and complete the release gate. No registry upload is planned.

The first writer belongs to v0.34.1; complete DER acceptance and standalone
BER have separate roadmap entries. A successful framing check is not a claim
that an arbitrary ASN.1 value or signed object is valid.
