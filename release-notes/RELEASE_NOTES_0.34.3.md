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

The standalone OID-IRI and RELATIVE-OID-IRI codecs implement the lexical
wire forms in X.680 §§12.26–27, 34–35 and X.690 §§8.21–22. They check
[X.660 (07/2011) §§7.3–7.6](https://www.itu.int/rec/T-REC-X.660-201107-I/en)
including hyphen positions in characters, not bytes, and numeric bounds
for an explicitly numbered absolute root. They preserve original UTF-8;
assignment, alias comparison and relative resolution need a registry/context.
No Unicode library or network lookup is part of the codec.

For reproducibility, the table intersects the X.660 non-ASCII ranges with
assigned characters in ISO/IEC 10646:2011. [Unicode Appendix C](https://www.unicode.org/versions/Unicode16.0.0/core-spec/appendix-c/)
documents the U+20B9 difference from Unicode 6.0. To check the table, run
`python3 scripts/pki/der_iri_repertoire.py UnicodeData.txt --age DerivedAge.txt`
with the two [Unicode 6.0 data files](https://www.unicode.org/Public/6.0.0/ucd/).
The script pins both digests. The shipped public-constructor test visits every
non-ASCII scalar and compares the count and fingerprint against DerivedAge;
the archive must include the Unicode license. OpenSSL implicit-tagged UTF8String
generation matched absolute and relative wire fixtures (framing only).

DATE, TIME-OF-DAY and DATE-TIME use primitive tags 31–33 and exactly 8, 6
and 14 ASCII digits respectively (X.680 Table 6 and §§38.4.1–3; X.690
§§8.26.2–4 and 11.9). Local end-of-day midnight is preserved and does not
cause date arithmetic. Decoding validates the calendar and clock spelling,
not the local zone, leap-second history or a PKI validity interval.
The [shipped fixtures](../crates/brynja-encoding-der/src/asn1/time/useful/tests.rs)
check the X.680 examples, rejection without repair, both midnights and
capacity failure before output. A 400-year date census matches Python
datetime's Gregorian ordinal sequence; all one million six-digit clock
strings are checked against the reference set's count and fingerprint.

DURATION (universal tag 34) has a strict wire decoder and a separate constructor
for ASN.1 notation. The constructor omits the initial P and nonfinal zero units,
uses a decimal point and preserves the final unit and its fractional precision.
The [packaged tests](../crates/brynja-encoding-der/src/asn1/basic/duration/tests.rs)
check literal encodings, standalone weeks, out-of-order units, unchanged buffers
on error and all 728 nonempty absent/zero/nonzero layouts of the six calendar
and clock units. OpenSSL implicit-tagged IA5String generation matched the
framing for five examples; it did not validate the DURATION grammar.

General TIME (universal tag 14) now accepts standalone clocks at hour, minute
or second precision, with optional decimal fractions, and duration-only
intervals with their leading P. Unlike the compact useful types, TIME keeps
separators (X.690 §§8.26.1 and 11.9). Local, UTC and explicit offsets remain
distinct. The offset range follows X.680 Table 6 (−15 to +15 hours); the
informative Annex J.2.11 gives a different upper bound. The
[packaged tests](../crates/brynja-encoding-der/src/asn1/basic/general_time/tests.rs)
check literal encodings and all 20,200 two-digit signed hour and hour:minute
spellings, including invalid minutes and noncanonical whole-hour offsets.

General TIME dates retain their extended spelling (X.680 Tables 6–7 and
Annex G.3). Calendar, ordinal and ISO week dates that identify a day may
be followed by a clock. A century, year, month or week without a day is
valid on its own. Year zero uses the proleptic Gregorian calendar; signed
expanded years are bounded by the caller's octet limit, not a machine
integer. Tests compare February 29, ordinal day 366 and ISO week 53 over
four equivalent 400-year cycles against a reference derived from Python
`datetime` over years 2000–2399. The compact DATE profile is unchanged.

General TIME also accepts the four interval forms in X.680 Tables 6–7,
with or without a recurrence prefix. Endpoint pairs must have compatible
date, year, clock accuracy and zone settings. X.690 §11.9 requires the end
to omit a repeated numeric offset; a `Z` endpoint is not such an offset.
Counts are checked as decimal text under the input ceiling, never used as
an iteration bound. The [interval tests](../crates/brynja-encoding-der/src/asn1/basic/general_time/interval/tests.rs)
include 75 combinations of zone spellings and recurrence prefixes, plus
malformed and mixed-precision intervals. This is notation validation, not
chronological ordering, time-zone conversion or scheduling.

### Registered graphic strings

ObjectDescriptor is an implicitly tagged GraphicString, not an identifier
(X.680 §48). The standalone codec checks the five distinct universal tags
7, 20, 21, 25 and 27 using X.680 Table 8 and X.690 §§8.23.5, 8.25 and 11.4.
Every value starts in its type's designated G0 set. The reviewed wire
profile admits SPACE, the applicable graphic positions of ISO-IR 6 and
102, and DELETE only for TeletexString, VideotexString and GeneralString.
It admits G0 designation immediately before the first graphic using
the new set, never for a redundant designation or an unused reset.
VideotexString does not admit IR 6. The original PKI reader is unchanged.

Register charts reviewed: [ISO-IR 6](https://itscj.ipsj.or.jp/ir/006.pdf)
(SHA-256 `216b009364866e7b26715af1a201826976a045a229c81c3a599ce0365f73252a`)
and [ISO-IR 102](https://itscj.ipsj.or.jp/ir/102.pdf)
(`a1848d1dab7fed4cf8e4c05561566b6b9d5aeac6be91e3b21e022f0d5f66f6ad`).
The six prohibited graphic positions of IR 102 are rejected. Its conditional
positions 2/3 and 2/4 are not admitted yet. `UnsupportedRepertoire` means
the codec cannot validate that input, **not** that it is valid elsewhere.

The [packaged tests](../crates/brynja-encoding-der/src/asn1/basic/registered/tests.rs)
check every initial octet under each tag, each possible first graphic after
the two designation sequences, and exact output and failure boundaries.
Five wire fixtures agreed with the independent pyasn1 DER encoder; that
comparison checks framing and byte preservation, not repertoire validity.

Still open: further registered graphic and control sets, the IR 102
conditional cells, and their ISO 2022 designation and invocation rules.
Edition-specific rules, independent fixtures and platform/review evidence
remain prerequisites for milestone completion. No release tag or publication.
