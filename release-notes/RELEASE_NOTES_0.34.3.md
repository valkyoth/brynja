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

The standalone REAL codec follows X.690 §§8.5 and 11.3. Binary components
preserve the sign, odd unsigned magnitude and minimal signed exponent. Decimal
components preserve every digit of the normalized coefficient and exponent;
there is no conversion through a machine float. Zero, minus zero, both
infinities and NOT-A-NUMBER have distinct encodings. The existing PKI
compatibility dispatcher is not broadened by this standalone API.

The [REAL tests](../crates/brynja-encoding-der/src/asn1/basic/real/tests.rs)
check exact components against literal encodings, BER-only alternatives,
unchanged output on failure, the 255-octet binary exponent boundary and
32,768 short header/magnitude combinations. Three binary wire fixtures
were cross-checked with pyasn1 0.6.5; three decimal fixtures were interpreted
independently with Python Decimal. These are development checks, not project
dependencies. The decimal wire comparison uses X.690 §11.3.2 directly:
pyasn1 omitted the required full stop in the decimal examples tested.

Still open: ObjectDescriptor and register-based string repertoires;
TIME, DATE, TIME-OF-DAY, DATE-TIME and DURATION; OID-IRI and RELATIVE-OID-IRI.
Edition-specific rules, independent fixtures and platform/review evidence
remain prerequisites for milestone completion. No release tag or publication.
