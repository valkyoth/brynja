# v0.34.3 — Canonical DER extended value codecs (in development)

The standalone DER crate now uses the same validators to read and write
seven string repertoires (UTF8, Numeric, Printable, IA5, Visible, Universal
and BMP), UTCTime and GeneralizedTime. These are strict constructors from
canonical contents, not transcoders or timezone converters. No dependency
or PKI schema was added. The original PKI reader profile is unchanged.

The [literal fixtures](../crates/brynja-encoding-der/src/asn1/basic/text_tests.rs)
exercise X.690 §§8.23, 10.2, 11.7 and 11.8 under the
[pinned editions](../assurance/der-foundation/README.md#reviewed-sources-and-rights).
They check exact output, size rejection without partial writes, repertoire
errors, calendar dates and fractions. Run `python3 scripts/pki/check-der-consumer.py`
to repeat the unpacked tests and the public consumer on both Rust endpoints
(1.90.0 and 1.100.1), including a Cortex-M compile check.

Still open: REAL; ObjectDescriptor and register-based string repertoires;
TIME, DATE, TIME-OF-DAY, DATE-TIME and DURATION; OID-IRI and RELATIVE-OID-IRI.
Edition-specific rules, independent fixtures and platform/review evidence
remain prerequisites for milestone completion. No release tag or publication.
