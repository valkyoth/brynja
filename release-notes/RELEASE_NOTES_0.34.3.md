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

## Pre-review package and platforms

The [frozen platform record](../assurance/der-foundation/v0.34.3-platforms.tsv)
is for code and consumer commit `305111ac6537ebe3e584bda264bea16f7211488d`.
The exported bundle's SHA-256 was
`908f94d740d7b799ec80f2dd7f24830a4208f7bce64a2780a257cdc320688e6f`. This identifies the
actual transfer, not a reproducible tar timestamp or independent attestation.

- Each Rust endpoint passed 264 unpacked library tests (226 registered-string
  tests), three reader contracts and the doctests. Cortex-M was compile-only.
- The [hosted replay](../assurance/der-foundation/README.md#replaying-the-packaged-platform-checks)
  passed 57 consumer cases per compiler on Linux x86-64, Linux ARM64,
  Linux RV64, Apple Silicon macOS and Windows x86-64 MSVC. Windows ran
  on the dedicated host-CPU KVM guest; its identity, VBS and Memory
  Integrity were checked. These are ordinary processes, not enclave tests.
- ARM64 and RV64 also ran under QEMU user-mode. The ten executables for
  each of those targets matched the corresponding native hashes. Windows
  executables matched their staged hashes. The 70 rows represent 50
  distinct target/compiler/suite combinations, not 70 different builds.
- Both existing Kani integer-normalization harnesses passed. They do
  not prove properties of REAL, time notation or registered character sets.

The [rule gate](../assurance/der-foundation/README.md#resuming-v0343)
requires the 35 named library witnesses, the paired external inventory and
the intact platform record. It does not replace the scoped review or
turn the v0.34.6 CEX blocker into a full-repertoire claim.

## Changes after the platform snapshot

The explicit Videotex budget can now only tighten the input-relative
ceiling. `BasicValue::uses_agreement()` and `BasicWritePlan::uses_agreement()`
distinguish nonstandard string contexts without changing the universal
tag or DER encoding. The flag participates in value equality but does not
identify which dictionary or agreement was used. Revalidate under the
intended context before exchanging values between protocols.
`VideotexReentry` is non-exhaustive.

The follow-up passed 266 library tests, three reader contracts, 16 doctests
and 57 external cases per Rust endpoint. ARM64 and RV64 replayed the
external cases under QEMU. Windows MSVC was cross-linked and macOS ARM64
and Cortex-M were compile-checked. The earlier native runs above are not
observations of this follow-up.

## Text and time repertoires

UTCTime explicitly limits seconds to 00–59 (X.680 §47.3). GeneralizedTime
instead uses ISO 8601:2004 (§46.3). The standalone pair accepts second 60
and its canonical fractions in the last UTC minute of a month
([ITU-R TF.460-6, Annex 1 §2](https://www.itu.int/dms_pubrec/itu-r/rec/tf/R-REC-TF.460-6-200202-I%21%21PDF-E.pdf#page=3)).
It neither looks up historic leap seconds nor predicts new ones. The PKI
compatibility reader still rejects those spellings. The
[progress gate](../assurance/der-foundation/README.md#resuming-v0343)
requires both sides of this distinction in each packaged build.

The standalone UTF8String, BMPString and UniversalString constructors check
the repertoire pinned by X.680 §§2 and 41 and X.690 §8.23. The older PKI
decoder's scalar-only behavior is unchanged. For the edition mapping see
[Unicode version history](https://www.unicode.org/versions/) and
[ISO/IEC 10646:2003 §§2, 7–10, 15–16 and Annex H](https://www.unicode.org/L2/Historical/EdHart-X3L2-Arch-2004-02-12/ISO10646/Combined%202003/ISO-10646-2003-Acrobat4.pdf).
To reproduce the interval table, run
`python3 scripts/pki/der_text_repertoire.py UnicodeData-4.0.0.txt DerivedAge-4.0.0.txt`
against [these pinned data files](https://www.unicode.org/Public/4.0-Update/).
This is not the newer OID-IRI table. The two data sources agree on 233,915
positions including private use and controls, excluding surrogates and
permanent noncharacters. Four shift controls are disallowed on the wire.
The packaged census checks all code positions in each applicable form,
including invalid scalars, and all 256 octets for each one-byte type.

These are encoding checks, not normalization or display processing.
U+FEFF is preserved as a character, never interpreted as a signature.
Explicit escapes ([ECMA-35 §13](https://ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf#page=38))
are excluded from IA5String and UTF8String. For BMPString and
UniversalString, code-extension shifts, designations and subset selection
are distinguished from permitted presentation controls. Controls are
recognized at character boundaries, not within other code positions.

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

An explicit or inherited UTC offset also constrains a positive leap-second
spelling. The corresponding UTC minute must be 23:59 and a supplied date
must map to the end of a UTC month. A positive offset therefore needs the
first *local* day of the next month. Without an offset the codec cannot
infer a zone. The calendar census checks 443,600 slots (including invalid
ones) in calendar, ordinal and ISO week notation over 2000–2399 against
signatures derived independently with Python's `datetime`.

### Registered graphic strings

ObjectDescriptor is an implicitly tagged GraphicString, not an identifier
(X.680 §48). The standalone codec checks the five distinct universal tags
7, 20, 21, 25 and 27 using X.680 Table 8 and X.690 §§8.23.5, 8.25 and 11.4.
Every value starts in its type's designated G0 set. The reviewed wire
profile admits SPACE, the applicable graphic positions of ISO-IR 6, 13, 72,
87, 89, 102, 103, 128, 150, 165 and 168 in G0, and the G1 graphics listed below. DELETE is
admitted only for TeletexString, VideotexString and GeneralString.
It admits G0 designation immediately before the first graphic using
the new set, never for a redundant designation or an unused reset.
VideotexString does not admit IR 6 or 103. The original PKI reader is unchanged.

GraphicString, ObjectDescriptor and GeneralString also accept twenty
ISO 646 sets in G0. They have 94 graphic positions (21–7E hex) apiece but
different assignments. For example, 5C hex is a yen sign in Japanese Roman
and an Ö in German. The wire retains the designation; there is no Unicode
conversion. These sets cannot be used to complete a pending T.61 modifier,
and none belongs to the TeletexString or VideotexString lists in X.680 Table 8.

| Register entry | G0 designation | SHA-256 of registration PDF |
| --- | --- | --- |
| [IR 4, British](https://itscj.ipsj.or.jp/ir/004.pdf) | `ESC ( A` | `f8004a89a6f81ee6c5305c0a9047264298a29b5404f1cb9d870b6e3174381fc0` |
| [IR 14, Japanese Roman](https://itscj.ipsj.or.jp/ir/014.pdf) | `ESC ( J` | `eeefd6990c98dcb078582455406f6194855b9373116cdc02926936dc851db325` |
| [IR 15, Italian](https://itscj.ipsj.or.jp/ir/015.pdf) | `ESC ( Y` | `11d086551caf2b4d02ce535fcaab06b667469dcdfe7d21dd3b246c3c18ec4bcf` |
| [IR 21, German](https://itscj.ipsj.or.jp/ir/021.pdf) | `ESC ( K` | `6e94da49c61da7c0a48e90a9d3d85d11f3b9646c0634e31b71844e3f93309dbc` |
| [IR 69, French (1982)](https://itscj.ipsj.or.jp/ir/069.pdf) | `ESC ( f` | `4952863550083af6e991bc73e33ff95e00d3a781acd69cd6378ffd162bc17baa` |

GNU iconv converted all 470 graphic positions in those first five ISO-IR encodings.
This checks cell membership and the example assignments, not DER escape rules.
The three package-external wire examples independently matched pyasn1 framing.

The following eleven ISO 646 variants use the same occupied cells. The table
gives the final byte of `ESC (` in hex and one graphic from each packaged
fixture. The two Swedish, Norwegian, Portuguese and Spanish registrations
each keep distinct identities. In particular, IR 61 is the historical
version 2, not an alias for IR 60. Nothing here changes the allowed sets
for TeletexString or VideotexString.

| ISO sheet and variant | G0 final (hex) | Example graphic (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 10](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/010.pdf), Swedish (basic) | 47 | 5C = Ö | `9669a92e85c044d759a583abe4b53fc4357c245b764f1bab0ab475159488cd65` |
| [IR 11](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/011.pdf), Swedish (names) | 48 | 40 = É | `0f357a3389e36064428f3c339f44ad72328af7d04055e016fde6b34c82c9dbb0` |
| [IR 16](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/016.pdf), Portuguese (Olivetti) | 4C | 40 = § | `6cfb0f408159c50859b12eb7a3d30495a732ed62157c6e3df5e54ac8d731cc85` |
| [IR 17](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/017.pdf), Spanish (Olivetti) | 5A | 5D = ¿ | `ea4b34bbfbce09b84b3dba5503b97570e4051716b3f5711877db2df3516bf69f` |
| [IR 57](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/057.pdf), Chinese GB 1988-80 | 54 | 24 = ¥ | `9305bffba4c08ba699e4cc704f58e3f5698c81d99a265e925c11c281d78b2281` |
| [IR 60](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/060.pdf), Norwegian (version 1) | 60 | 23 = # | `d3e81fd1b9f9ba26f42781288d2a14e84d1002d4aa7c40b32c5c7798ed0ddf50` |
| [IR 61](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/061.pdf), Norwegian (version 2, withdrawn) | 61 | 23 = § | `1445de1624405503edae182b34dccb616e302971dd9ba8e24833f2734a61a2f1` |
| [IR 84](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/084.pdf), Portuguese (IBM) | 67 | 40 = ´ | `64c9290c8a684ecde13c23dfa24e5529c1f4ffbe0aee0b4cf4ab9ad15e632ca2` |
| [IR 85](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/085.pdf), Spanish (IBM) | 68 | 5D = Ç | `63e2cf27552e7e503e3352d36a9184ead456fb292871cfac84f53874d3b0816f` |
| [IR 86](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/086.pdf), Hungarian | 69 | 7E = ˝ | `0b8cea0d4edf27df41969ee71fe4cf42bbe551bdc9b639d98b4b12b44dff4b44` |
| [IR 141](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/141.pdf), Serbocroatian and Slovenian Latin | 7A | 5B = Š | `c3835452f3464364b872d135335633e7cf28036f12433fcbcea8b3ba1c150b0a` |

GNU iconv decoded all 1,034 graphic positions in these eleven encodings and
agreed on the example assignments. Separately, pyasn1 reproduced the DER
framing for all 33 witnesses (eleven sets × three tags); it did not validate
the ISO 646 assignments.

The four remaining ISO 646 charts admit all 94 spacing positions but give
some punctuation a second meaning when it precedes or follows BACKSPACE.
GeneralString preserves both orders, including combinations across chart
changes and repeated overprints. [ISO 646:1973 §5.2](https://cdn.standards.iteh.ai/samples/2823/380b0375541d4a87baaaf782673762b1/ISO-646-1973.pdf#page=7)
describes the three-character accent form. [ECMA-35 §6.3.3(a)](https://ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf#page=20)
and [ECMA-6 §7 and B.2.3](https://ecma-international.org/wp-content/uploads/ECMA-6_6th_edition_december_1991.pdf#page=16)
distinguish overprinting graphics from negotiating a particular repertoire
of glyphs. The codec requires a graphic operand, not an orthographic or NFC
match. The complete next graphic goes through the active decoder; a chart
change cannot stand in for its missing cell. IR 25 note 2 requires its
single positions for é and ç instead of composing the IR 25 cells. The
Canadian registrations have no such prohibition. The meaning of 08 hex depends on the active C0:
IR 132/134/135 assign cursor movement (APB), not BACKSPACE. APB separates
the graphics; designation and invocation alone do not break adjacency.
GraphicString and ObjectDescriptor do not admit BACKSPACE.

| ISO-IR sheet | G0 final | Dual-use bytes (hex) | Packaged spacing example | PDF SHA-256 |
| --- | --- | --- | --- | --- |
| [IR 2, ISO 646:1973 IRV](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/002.pdf) | @ | 22, 27, 2C, 5E | 24 = ¤ | `7ed5aed7928ac2794333da9f96f2a1d878de14cf1fc09e05742421db5093e2be` |
| [IR 25, French (1973, withdrawn)](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/025.pdf) | R | 27, 2C, 5E | 23 = £ | `d344ecefa119b81a7f0ba8d8b3363b4290f3e1d72c429e1110f6d2365a74ad0c` |
| [IR 121, Canadian alternate 1](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/121.pdf) | w | 22, 27, 2C | 5E = î | `7385c8a895773f233e84b3b21a8720db2b7f0d74e89c5462b696bfaf8ecc207b` |
| [IR 122, Canadian alternate 2](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/122.pdf) | x | 22, 27, 2C | 5E = É | `9367767e429c63bb9d4b07acbf9f21f05f1fef36e90e135b24401cf9a0d75f54` |

The six JIS C 6229 OCR sets and the E13B magnetic-ink set also designate G0
with `ESC (`. Only the following graphic positions may follow designation;
an alternate printed shape does not introduce another byte. For example, IR
95 has a reverse solidus at 25 hex and no digits, whereas IR 98 has the
digits followed by four symbols. Neither set is ASCII with a different font.

| ISO sheet | Final | Graphic octets (hex) | Cells | Registration PDF SHA-256 |
| --- | --- | --- | ---: | --- |
| [IR 91](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/091.pdf), Japanese OCR-A | `m` | 22–3F, 41–5A, 5C–5D, 7C | 59 | `4a3c57ffd272b1974793b3c2e534e29428ceb32ef36d1e39e09df05943498cb3` |
| [IR 92](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/092.pdf), Japanese OCR-B basic | `n` | 21–5F, 61–7D | 92 | `bd5756d2cd92b216d7b2349e0b09affa4104e12b84c9cad413114bbb42af6aba` |
| [IR 93](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/093.pdf), OCR-B additional | `o` | 23–25, 27 | 4 | `35401b625e1feb90134b55a918d663356818035dcd6c95fe957b22a51b536eae` |
| [IR 94](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/094.pdf), Basic hand-printed | `p` | 21–5F, 7C | 64 | `2417e42914ef07ef7e444126efc01b7717c28daf02f3844ba17cbe202338836e` |
| [IR 95](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/095.pdf), Additional hand-printed | `q` | 25 | 1 | `86e9a0d07348a64a4d600591e50a1b05ecba73686881d890122d17251300ecf5` |
| [IR 96](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/096.pdf), Hand-printed Katakana | `r` | 22–23, 26, 30–5F | 51 | `04f7b1566d0292be448791f3b0d9b5e0c3854221ba6b6032a90475e8d532a5ef` |
| [IR 98](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/098.pdf), E13B (magnetic ink) | `s` | 30–3D | 14 | `f7979e8446f4d2bee73878e3a0f80ce24187f54d5680f89b85c5cea3214b8571` |

The tests distinguish a first graphic from SPACE or DELETE, whose later
use follows the ASN.1 string type. GNU iconv independently confirmed the
occupied cells of IR 92 and IR 98; pyasn1 checked DER framing for all seven
sets under the three permitted tags, not the OCR character assignments.

The three INIS registrations explicitly list G0 designations. Although the
two extensions were historically used in G1 beside IR 49, DER uses the lowest
registered slot (G0). Only GraphicString, GeneralString and ObjectDescriptor
admit these sets. Unassigned cells are rejected, not treated as ASCII.

| ISO sheet | G0 final | Graphic octets (hex) | Cells | Registration PDF SHA-256 |
| --- | --- | --- | ---: | --- |
| [IR 49, INIS ISO 646 subset](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/049.pdf) | W | 24–25, 27–3E, 41–5B, 5D, 61–7A, 7C | 81 | `c804d6ce0fbe5eab91e328426828303094bfeee00775af0bd9dc9e99cf64d65c` |
| [IR 50, INIS non-standard extension](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/050.pdf) | ] | 3A–3E, 5E–7E | 38 | `6d9d8cbe551e1d61513aa31de5439c8cbb2e9da07649988e01fb88cb100c9fe6` |
| [IR 51, INIS Cyrillic extension](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/051.pdf) | ^ | 2C, 2E–7E | 82 | `3fdc4f53c6cc9ff4ea1e9022dd6c6c7e0d6abdf11d5ee74757786dc7214e43d8` |

GNU iconv independently agreed on the occupied cells across the three charts.
The external package fixture round-trips IR 49 vertical line, IR 50 small
alpha and IR 51 Cyrillic small yu in each of the three permitted tags.

Six Greek registrations use G0 in GraphicString, GeneralString and
ObjectDescriptor. The two Olivetti charts both leave 71 hex empty. Unlike
IR 150, the ELOT IR 88 chart leaves 4A, 57 and 6A empty. IR 88 is the
withdrawn encoding, not an alias for its successor IR 126.

| ISO sheet | G0 final (hex) | Packaged graphic (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 18, Olivetti Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/018.pdf) | 5B | 41 = small alpha | `7060f246172057e09ff55c744ae5710f172497741005b5cde76d8a71a32f9cbe` |
| [IR 19, Olivetti Latin/Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/019.pdf) | 5C | 61 = capital alpha | `7ca839b9e8eeaeaae4a72a1a3ccfc288eed814a28bef077da494d1ec6db6d2bc` |
| [IR 27, Honeywell-Bull Latin/Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/027.pdf) | 55 | 40 = capital delta | `6a084b2d426c8a614738b7f5129e34f3f2b72887d3c33d7db5ee298f14c8bda5` |
| [IR 31, bibliographic Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/031.pdf) | 58 | 59 = raised period (colon) | `2006784a60655960304cc9ceeb05599355242d83352e0ebbe2aff4fb8eef14f2` |
| [IR 55, bibliographic Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/055.pdf) | 53 | 3B = middle dot (colon) | `bc4821880ec53b4bf2c30ef6cfeb2de55ff8ac75125733f64da0934f7c105523` |
| [IR 88, ELOT Greek](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/088.pdf) | 6A | 77 = terminal sigma | `0bcae39e969ce89ad4b926cc0b0cc7c838a6720e99461f19460c9d9d2e7d815c` |

IR 31 sheets 3.109/3.111 place both numeric signs **after** the numeral
letter: 5E hex for values below 1000 and 5F for thousands. IR 55 sheets
3.183/3.185 place 34 **after** the letter but 35 **before** it. The codec
recognizes adjacent pairs with unaccented numeral letters. For thousands,
the operand is a letter for one through nine, including the archaic six
forms. For the upper sign, alternate word forms are not admitted; IR 31's
7C (sampi, printed as 9000 on the sheet) is not inferred to mean 900.
Instead its documented thousands use takes 5F.
No numeric value is computed or whole numeral spelling certified.

IR 31 sheets 3.107–3.109 assign eight distinct cells (35–38 and 3B–3E
hex) to a breathing, alone or with an accent, printed before a capital.
The three broad tags accept one such cell immediately before its base.
For example, 37 41 is capital alpha with smooth breathing and acute;
there is no separate acute byte. The tested subset consists of capital
vowels with smooth or rough breathing, with these restrictions:
upsilon takes only rough breathing, and epsilon and omicron do not take
circumflex. Rho takes only the unaccented rough breathing. This base list
was cross-checked against the corresponding precomposed Greek capitals
in Python's Unicode 15.1 database, not used to derive the wire order.
IR 31 cells 21–2F also precede the letter. For transmission order we
cross-checked the 1976 chart's own ISO 5428 attribution against an
independent implementation: Pike's [IR 31 map](https://github.com/pikelang/Pike/blob/9a400ec3213728c2991f49738007f0fbbe344ca3/src/modules/_Charset/tables.c#L422)
classifies these cells as nonspacing, and its [decoder](https://github.com/pikelang/Pike/blob/9a400ec3213728c2991f49738007f0fbbe344ca3/src/modules/_Charset/charsetmod.c#L267)
moves single and double marks past the following base. This comparison
is about direction only, not Pike's accent identities or Unicode output.
The double marks are encoded directly; 2A (iota subscript) is last
before alpha, eta or omega. 24 29 is circumflex over diaeresis.
Lowercase breathings 25–28 and 2B–2E are distinct from the capital
cells. The tests sweep every candidate base for all fifteen marks.

IR 55 assigns its seven marks to 21–27.
[ISO 5428:1980 §§5.1–5.2](https://cdn.standards.iteh.ai/samples/11470/413672270b7f42a0aa68a73004a9b108/ISO-5428-1980.pdf#page=9)
places diacritics before the letter, in visual order. The three broad
string tags preserve the adjacent encoded clusters. In particular:

- Grave or acute on either case of the seven vowels; diaeresis on iota or
  upsilon; circumflex on alpha, eta, iota, upsilon or omega.
- Notes 3 and 4 and the ISO table give 25 smooth and 26 rough, despite
  the conflicting Latin names in the register. Capital upsilon and capital
  rho take only the rough breathing. Either breathing can occur on small
  rho; neither takes an accent there.
- A breathing or diaeresis can precede grave or acute; circumflex
  above either comes first. Iota subscript comes last **before** either
  case of alpha, eta or omega, even when printed after a capital.

A control, SPACE, a change of register or the end of contents cannot serve
as the missing letter. The chart and tests do not establish Greek
orthographic validity. GNU iconv was available for IR 18, 19, 27,
55 and 88, but not IR 31; the registration sheets govern the byte checks.

Four bibliographic or supplementary sets have G0 examples under all three
broad tags. IR 38 and 53 have similar charts but differ at 34–35 and
66/76 hex. IR 39 has different holes in its upper- and lowercase columns;
it cannot be validated by folding one case into the other.

| ISO sheet | G0 final | Example byte (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 38, DIN 31624](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/038.pdf) | O | 34 = reverse solidus | `42ff603c9fbaf7518ea3253568a2e88f7accf8ef00635486e031c0603a2665cd` |
| [IR 39, African languages](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/039.pdf) | M | 7E = lateral click | `15510e5c252717ffbff519a7beb8a07cb26295be9111ad527016cddfd61826c9` |
| [IR 53, ISO 5426](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/053.pdf) | P | 66 = capital IJ | `06711b562bbcb6a07e2885371f8095a160b5389ca12c7a75a68916d00565fa0e` |
| [IR 90, ISO 6937/2 supplementary](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/090.pdf) | l | 60 = ohm sign | `17fa6adc17d37e53086cc80f9a52ab8d68b1e229eda0039bd9c5d66092c8a5eb` |

The codec preserves 45 spacing positions each in IR 38 and 53, all 60
assigned positions in IR 39, and 69 spacing positions in IR 90. In IR 38
and 53, 5C is unassigned. For
two-letter signs, IR 38 sheets 3.120–3.122 and IR 53 sheets 3.171–3.173
assign the same left half (5D) to ligature and double tilde. It precedes
the first letter; the right half (5E or 5F respectively) precedes the
second. A right half in the other registration cannot complete the pair.
The tested bases are the assigned letters in columns 6–7 of the originating
chart or A–Z/a–z in its companion set: German IR 21 for IR 38, and the
IRV letters in IR 2 or IR 6 for IR 53. IR 21's seven national
letter cells (5B–5D, 7B–7E) can also complete IR 38 sequences. Stacks
are permitted on either half; a second span cannot take the place of
the required right half. See also [ISO 5426:1980](https://cdn.standards.iteh.ai/samples/3468/048539960c084c5f9378fffb7aa4db36/ISO-5426-1980.pdf#page=8)
for the IR 53 mark-before-letter rule.

For **IR 38 single accents**, sheet 3.120 lists the mark positions and
note 5 on sheet 3.122 says they leave the active position unchanged. The
following spacing letter occupies that position (see the [CEN character-set
guide, §5.2.3](https://open-std.org/CEN/TC304/guidecharactersets/guideannexa.html)).
All 28 marks (40–5B) can qualify a letter in the chart or its registered
companion DIN 66003 (IR 21, `ESC ( K`). IR 38 does not impose IR 53's
top-to-bottom order. IR 21's directly encoded umlauts and IR 38 trema
combinations select different register cells (X.690 §11.4 note 2).
The original 17 independently witnessed mark bytes
are 41–48, 4A, 4D–50, 53–54, 56 and 5B hex. Corresponding combining
scalars, in order, are 0300–0304, 0306–0308, 030A, 030B, 031B, 030C,
0327, 0328, 0325, 0323 and 032D hex. Admitting only a case-sensitive
base/mark with a one-character Unicode 3.2 NFC witness, and using the direct
IR 21 cells for Ä/Ö/Ü and ä/ö/ü, gives 301 spellings. NFC is used to
choose test witnesses, not by the codec. In particular 49 is **middle bar**
and 57 is **oblique stroke**; neither inherits the IR 53 meaning. All remain nonspacing.

The IR 53 regression corpus retains 320 single-accent witnesses: 158 mark/base pairs
in both cases and four case-specific forms (İ, ẘ, ẙ and ǰ). To reproduce the
selection, take the **Final** combining character for cells 40–5B hex in
the [ISO 5426 mapping, pp. 3–4](https://www.unicode.org/L2/L2000/00220-map-5426.pdf).
For each ASCII letter (case-sensitive), require the letter followed by
that mark to compose to one character under Unicode 3.2 NFC
(`unicodedata.ucd_3_2_0.normalize("NFC", letter + mark)` in Python).
There are two explicit exceptions: retain E/I/U for diaeresis (48) and
A/O/U for umlaut (49). Section 4.2 distinguishes those wire forms even
though Unicode maps both to U+0308. This selects independently checkable
examples; lack of a precomposed character does not make an IR 53 sequence
invalid under the standard. The codec never normalizes input.
A base must be an actual IR 53 letter or a letter in IR 2 or IR 6,
not just an ASCII-looking position in IR 53. Section 5.1 gives the wire order for vertically separated marks:
above, below, then base. Witnessed pairs (hex) and letters include
45+53/O, 42+50/C, 46+50/E, 45+56/LR, 47+56/S, 43+56/AEO and 46+56/A.
For example, U+1EAD (ậ) witnesses the base and the two marks, **not**
their wire order.

For two marks **above** an ASCII letter, IR 53 and ANSEL share 74
case-sensitive spellings (22 ordered mark pairs). Besides the visual-order
rule in §5.1, the wire witnesses come from the separate ISO 5426 and MARC
encoder tables in [smc.bibencodings 0.1](https://pypi.org/project/smc.bibencodings/0.1/),
source ZIP SHA-256 `6a0a4d6cc688cbe9d1f2ac1163ffa7d2c1d74b97827f39ab3b60b8c0ddd13225`.
To reproduce the corpus, select three-byte entries from each module's
`unicodemap`: two modifiers followed by an ASCII letter. Subtract 80 hex
from each modifier to get its GL cell. Keep IR 53 cells 40–48, 4A and
4F, or ANSEL cells 60–6A. The base must be in IR 2 or IR 6 for IR 53,
and in IR 6 for ANSEL. For example, IR 53 45 48 before small u gives
ǖ; 48 45 gives ṻ. ANSEL uses 65 68 and 68 65 respectively. IR 53 49
(umlaut) is not substituted for 48 (diaeresis). These are witnesses for
the modifiers, not a DER oracle: the DER tests separately require the
right designations and preserve the original bytes. The decoder takes any
number of marks within the input limit. In IR 53 columns 4 and 5 give
the upper and lower portions respectively; a spanning half is upper.
The first lower mark ends the upper portion. No sorting within either
portion is possible from bytes alone: reversing two marks can change the
character. The filing distinction between 48 and 49 survives round-trip.

IR 90 sheet 3.292 specifies ISO 6937/2 annexes B and C for its 13 accent
prefixes and underline (4C). As for IR 142, all thirteen can precede
SPACE, including the three deprecated alternatives.
For a Latin letter the G0 designation must change from IR 90 to IR 2 or
IR 6. Underline may also precede SPACE or an assigned IR 90 spacing cell.
Positions 40 and 49 are unassigned, not accent prefixes.

Six further teletext or mosaic registrations have broad-tag G0 witnesses.
The registration's intended display application does not put it in X.680's
finite VideotexString repertoire. IR 173 supersedes IR 72, retaining its
designation and adding 33 positions. The shared positions do not identify
an edition. The IR 173 fixture therefore uses 21 hex (DG 33), a position
absent from IR 72. A repeated designation still cannot switch editions.

| ISO sheet | G0 final | Standalone graphic positions (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 47, UK viewdata](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/047.pdf) | V | 21–7E | `58d7bcffee53832fe1bae47a1fbfea18edfed25a311beb3a50d96a1896bddf5b` |
| [IR 70, revised Videotex supplementary](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/070.pdf) | b | 21–3F, 50–55, 5C–64, 66–7E | `fe528e0ba23f2132f8b9915170001896125dfac9bc3f3316a61df2ce1ef8163a` |
| [IR 71, second mosaic set](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/071.pdf) | c | 21–7E | `e6b6e5c08bd91ed12d1913325d050f1199827ac059d2b2933cc93afaff2da6ac` |
| [IR 99, withdrawn ANSI supplementary](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/099.pdf) | t | 21–3F, 50–7E | `13aa47640e7567fb4c2d5b2ee35d6174dc64165cc3943d6e3e5ab4f94ffc6962` |
| [IR 137, T.101 mosaic-1](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/137.pdf) | y | 21–3F, 60–6D, 70–7D | `d7252c700eaa517b49912c2465a14a4f9ce4e5daba6f07f255778f61678f88a9` |
| [IR 173, third mosaic set](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/173.pdf) | d | 21–2D, 2F–7D | `ea156b45c3e9aa67b397a4cbdc9f2a776c21806a621a4dae7df0f4e18947318c` |

Revised IR 70 admits its 13 ISO 6937 Latin accents with IR 2 or IR 6
letters and all thirteen marks with SPACE. Sheet 3.232a specifies
ISO 6937/2 plus Addendum 1 except at the indicated positions. With Greek IR 150, acute and diaeresis
have their listed letter pairs; 40 hex (diaeresis with accent) takes only
small iota or upsilon, not a Latin letter or SPACE. See
[ETS 300 072](https://www.etsi.org/deliver/etsi_i_ets/300001_300099/300072/01_60/ets_300072e01p.pdf),
Part 1 pp. 28–30 (GI33 and GY33). IR 70 positions 49 and 4C remain unassigned.

Withdrawn IR 99 uses the ANSI X3.110 Tables 18, 26–27 combinations described
below for IR 128: all 16 marks with SPACE, and 13 marks with admitted IR 6
or IR 102 Latin base letters. Overbar, slant and underline on non-SPACE
graphics are display combinations outside the repertoire (§7.1). Selection of IR 99 does not change it to IR 128.
IR 99's fixture uses FULL CROSS at 65; the ISO sheet, not a
generic iconv conversion, establishes that assignment. The independent
pyasn1 round trips checked only the 18 DER frames, not their graphic cells.

The four NATS newspaper registrations use G0 in GraphicString, GeneralString
and ObjectDescriptor. The primary sets assign fixed-width unit spaces A and B
at 40 and 60 hex: those bytes are graphics, not aliases for 20 hex. Widths
depend on the typesetter; the codec preserves the bytes without laying out text.
Both additional sets assign only 41, 44–45, 50, 55, 5B–5C, 61, 64–65, 70,
75 and 7B–7C hex. Their letters differ even where their occupied cells agree.

| ISO sheet | G0 final | Example byte (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 8-1, Finland/Sweden main](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/008-1.pdf) | C | 40 = unit space A | `00835cf8b89ec0122d007fe0ad7cb06ec947dc744e7dba9aaf7753b4a24ccb43` |
| [IR 8-2, Finland/Sweden additional](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/008-2.pdf) | D | 5B = Æ | `406980b78c43bd6f0834b37505723fae16787512ed646965b9623d6b3f60cd8c` |
| [IR 9-1, Denmark/Norway main](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/009-1.pdf) | E | 60 = unit space B | `516ee0665781605015fe9ec9a4dfba69b63d13879c47e2bbe50bb72d8914d822` |
| [IR 9-2, Denmark/Norway additional](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/009-2.pdf) | F | 5B = Ä | `a68eef99ed6a00046cb34c5e576795763d894fc8b424d5de5135ab497a7560ac` |

The following four Cyrillic G0 registrations are admitted in GraphicString,
GeneralString and ObjectDescriptor. IR 146 mentions videotex applications,
but it is not in the ASN.1 VideotexString list in X.680 Table 8.

| ISO sheet | G0 final | Graphic octets (hex) | Registration PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 37, basic Cyrillic](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/037.pdf) | N | 21–7E | `7664d82fb1bcdb99aae465036f066e9b3fd6320b573ea1031f0d2247678393e1` |
| [IR 54, bibliographic Cyrillic extension](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/054.pdf) | Q | 40–4E, 50–53, 5B, 5D, 5F–73 | `1e246690a387492ce65500aa167c01c35b7575747d27c28d957a2719b8d762ea` |
| [IR 146, Serbocroatian Cyrillic](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/146.pdf) | { | 21–7E | `8e8409bddf5d358efe3fe54269d118e60ae461a72633f2a1db57724d09c9d952` |
| [IR 147, Macedonian Cyrillic](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/147.pdf) | } | 21–7E | `cb83e6655c1ba697a08debbc8573733b865a7b0e1bd97b9746348bc30f1b167c` |

The archive examples use 5F for IR 37 (small hard sign) and IR 54
(underline), and 5C for IR 146 (capital DJE) and IR 147 (capital GJE).
The amended IR 54 chart admits 42 cells, not every Cyrillic position in
the basic set. GNU iconv independently agreed on all 94 cell decisions in
each of IR 37 and 54; it was not used as an oracle for IR 146 or 147.

In register section 2.2, the six designations following IR 150 use
`ESC ( !` and finals A–F. They are available only in the three broad
graphic-string types. The codec keeps each registration distinct even when
two sets occupy the same positions. In IR 232, use the registered G0 row
and column (e.g. 31 hex); do not copy the high byte (B1) from the 8-bit
Turkmen mapping into GL.

| ISO sheet | Final | Admitted graphic positions | SHA-256 of sheet |
| --- | --- | --- | --- |
| [IR 151, Cuba](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/151.pdf) | A | All 94 | `e21c54cc0543a830a7d0a64c97fe383459bafaba70e15b00926308335af9f91e` |
| [IR 170, ISO 646 invariant](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/170.pdf) | B | 82; the 12 national-variant positions are unassigned | `adec2e68fcebbf8cf5ab0d2d03eb40b6c93f6b58115c7dda9273d47d4c2be141` |
| [IR 207, Irish Gaelic](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/207.pdf) | C | All 94 | `8effad11912b5d87cee9c810b62c0efbde1cafdb784eee26202f53d59426db33` |
| [IR 230, Turkmen](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/230.pdf) | D | All 94 | `e9c8cf8100d674356c57d53ba27d80ae9c5ff734213f7f1f675610b708f9fa6b` |
| [IR 231, ANSEL](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/231.pdf) | E | 34 spacing; 25 single marks and two pairs of spanning halves with the base restrictions below | `7252158c8a632b7b2cd9ce8fbe40eeb7cba0aca48ee058a00538b10f9f101649` |
| [IR 232, Turkmen](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/232.pdf) | F | 61; 31–4E and 50–6E hex | `5ae8f275e4031a410fec13f780f68b190ccd8ef12887b0d291b521143d11e272` |

IR 231 specifies that nonspacing marks precede their base. For a single
mark, the codec accepts an IR 6 ASCII letter or one of the IR 231 Latin
letter cells 21–26, 2C–2D, 31–36, 38, 3A or 3C–3D (hex). Register changes
select the base's alphabet; a byte shaped like an ASCII letter need not
be a letter in the current set. The ligature (6B/6C) and double tilde
(7A/7B) require left half, first letter, matching right half, second
letter, as described in the [Library of Congress account of the double-wide marks](https://www.loc.gov/marc/marbi/2004/2004-08.html).
For stacks, the [visual-order rule](https://www.loc.gov/marc/specifications/speccharmarc8.html)
and [ANSI Z39.47 §4.3](https://chronoplexsoftware.com/gedcomvalidator/gedcom/ANSI%20Z39.47-1985.pdf#page=8)
give the ordering. The [ANSEL chart](https://www.loc.gov/marc/specifications/codetables/ExtendedLatin.html)
puts 60–6A, 6D–6F, 7E and both spanning signs above, 70–79 below.
Any number of upper marks can precede any number of lower marks on
either base. For example, 63 72 before IR 6 small a denotes circumflex
above and dot below. The package checks long stacks and all truncated
prefixes of two-letter sequences, including register changes.
Validation preserves bytes; it does not certify spelling, normalize, or render them.

All five types admit two Japanese editions. IR 87 designates G0 with
`ESC $ B`; IR 168 requires `ESC & @ ESC $ B`. Each graphic occupies two
GL bytes. A control, shift or new designation cannot interrupt a pair.
The 1983 chart has 6,877 assigned positions; the 1990 chart adds row 84,
positions 5 and 6. The packaged matrix uses bitmaps derived from Python's
EUC-JP decoder for cell membership, not for DER escape syntax. It subtracts
those two positions for IR 87, as specified by the later registration.

GraphicString, GeneralString and ObjectDescriptor also admit IR 42 (1978,
`ESC $ @`) and IR 159 (supplementary, `ESC $ ( D`). TeletexString and
VideotexString admit neither. The public constructor was compared over
all 8,836 cells per set. Python's `iso2022_jp` accepts 77 later additions
under the 1978 designation: 39 extra symbols in row 2, 32 ruled lines in
row 8 and six kanji in row 84. IR 42 leaves those positions empty and
assigns 6,802 cells. IR 159 agreed with the supplementary plane of Python's
`euc_jp` on all cells (6,067 assigned). These checks concern occupied
positions, not glyph equivalence. pyasn1 independently matched the DER
framing of the three package-external examples.

The same three types admit JIS X 0213, with separate G0 designations:

| ISO registration | Edition and plane | Final | Assigned cells | Registration PDF SHA-256 |
| --- | --- | --- | ---: | --- |
| [IR 228](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/228.pdf) | 2000 plane 1 | O | 8,787 | `5cf9fc6a3abdeda88b3c2de98e33ecca6cb58c9c15b42e3f950dd358ccdd5eda` |
| [IR 229](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/229.pdf) | 2000 plane 2 | P | 2,436 | `ed763e79de0c71156c67fef58469913c53ff80c2a63019e4fb7a67d52486e9dc` |
| [IR 233](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/233.pdf) | amended plane 1 | Q | 8,797 | `28a57cecf24042569ebfc4892fb9e8479e33bb8ca7e43c83b4339cc8ea6e8abf` |

Strict Python `iso2022_jp_3` and `iso2022_jp_2004` decoders supplied
the independent row masks used by the packaged tests. The ten added
positions match IR 233 attachment B exactly. pyasn1 agreed on framing
and byte preservation for the three new examples under all three tags;
this is not a glyph or Unicode mapping check.

All five types also admit Chinese IR 165. DER designates it in G0 with
`ESC $ ( E`. The corrected register's cover states 8,446 characters;
the codec admits the 8,443 positions identified in its charts, not three
additional positions inferred from the cover. Rows 88 and 89 are reserved
for correspondence information and are not graphics.

For comparison, GNU libc 2.44 iconv mapped 8,388 of the 8,836 pairs to
single Unicode scalars. Each pair was tested separately with ISO-2022-CN-EXT
input (`ESC $ ) E SO` followed by the pair) and UTF-32BE output. This
compares cell membership, not DER designation. The remaining 55 charted
positions are row 6 cells 60–81 (background patterns), row 8 cell 31,
row 10 cell 71, and row 11 cells 1–31. These are decimal row/cell numbers
starting at 1. The TeletexString fixture containing 中 and the first background
pattern also matched pyasn1's DER framing byte for byte; this comparison does
not validate repertoire membership. No Unicode conversion or platform dependency
is used at runtime.

GraphicString, GeneralString and ObjectDescriptor also admit GB 2312-80
(IR 58, `ESC $ A`) and KS C 5601-1987 (IR 149, `ESC $ ( C`). Both
use G0 and two GL octets per graphic. Neither is in the X.680 Table 8
lists for TeletexString or VideotexString. Transfer encodings such as
EUC-KR or the G1 designation from ISO-2022-KR are not substitutes.

An independent run compared the public GraphicString constructor with
Python’s `gb2312` and `iso2022_kr` decoders at all 8,836 positions per
set. IR 58 agreed at every position (7,445 assigned). IR 149 admits
8,224: its row 2 cells 70 and 71 are empty on sheet 3.474, where the modern
decoder accepts € and ®. Row 4 cell 52, the Hangul filler, is assigned;
rows 41 and 94 are for local use only and are rejected in interchange.
The packaged tests also check every position after an earlier graphic,
and verify that new designations cannot interrupt a pair. The mixed Chinese
and Korean fixture and the filler fixture matched pyasn1 DER framing.

The final two multibyte registrations in the inventory apply to GraphicString,
GeneralString and ObjectDescriptor, not TeletexString or VideotexString:

- [Blissymbol IR 169](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/169.pdf)
  (`ESC $ ( F`, PDF SHA-256 `4c3383874ef94677111b025ca9a56ddeee282fcad9b03d9cbf3fc3d73167a75e`):
  the name list on sheets 3.627–628 and 3.728 bounds the 18 general characters
  and digits and the 2,267 directly encoded base symbols. For each of the 19
  indicators, read the [Notes column](../assurance/der-foundation/consumer/src/ir169-notes.txt)
  on sheets 3.628–728, using the key on 3.729. Note 2 permits one
  indicator on the whole symbol. Notes 3–9 exclude respectively indicator
  6, 1, 4, 11, 17, 5 or 19 where a direct code is specified. Do not infer
  more aliases by comparing rendered shapes. One explicit note 10 and
  671 blank entries give no permission. The consumer tests all 43,073
  pairs per broad type (30,092 admitted), separately from the cell grid.
  The transcription uses the grid positions on PDF pages 28–128, checked
  against printed row/column numbers. Exception numbers were cross-checked
  by digit shape and discrepant scans inspected directly, including the
  faint punctuation at 18/68.
  IR 169 §§1.2 and 1.4 give combination rules, not an octet order. The
  Brynja profile uses a base immediately followed by one optional indicator.
  [WG2 N5228 §§3 and 4.3](https://www.unicode.org/wg2/docs/n5228-blissymbols.pdf)
  discusses old and proposed models; it is not an IR 169 wire standard.
  No historical wire interoperability or glyph composition is asserted.
- [Korean IR 202](https://itscj.ipsj.or.jp/ir/202.pdf)
  (`ESC $ ( N`, PDF SHA-256 of the ISO archive copy
  `a3a7ac70e9098fdc0e7974849149f61855cb93bf93449580e2b35e9ae7db3c98`):
  the printed KPS 9566-97 chart assigns 8,259 cells. It excludes 188 local-use
  cells (row 15 and the second halves of rows 44 and 94) and 389 empty cells.
  The independent [ecma35lib 1997 mapping](https://github.com/harjitmoe/ecma35lib/blob/ea3289899cc69f8a2b9102d3d1262a1dc8a29317/ecma35/data/multibyte/mbmapscache.d/KPS_1997.json)
  agrees on occupancy except for row 12, cell 65: it maps ®, but page 6 of
  the registration leaves that cell blank.

The package tests cover every cell under all five tags, immediately after
designation and after an admitted pair. They check truncated pairs, bad
shifts and the error distinction between unsupported and unassigned cells.

The seven CNS registrations belong to the same three broad types. Use
`ESC $ (`, the final below and two GL bytes per graphic. Plane one separates
symbols, radicals, control pictures and ideographs with unassigned rows;
the control pictures are graphics, not escape sequences. Planes two through
seven fill consecutive positions up to a different last cell in each plane.
The registration sheets specify the historical repertoire, not a current
CNS edition or the set of available Unicode mappings.

| Registration | Final | Occupied | Chart only | Converter only | Sheet SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| [IR 171](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/171.pdf) | G | 6,085 | 218 | 0 | `34b607d97fe86c8f8533dfad0f0469026f5d33ec14127387d7941a92acd478c7` |
| [IR 172](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/172.pdf) | H | 7,650 | 0 | 0 | `a765ba6eac366a58ebfc72570723f4b6d6eb51f7bbe3399cee47712f29fe1c9c` |
| [IR 183](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/183.pdf) | I | 6,148 | 1 | 247 | `59bd313414239f9544d707e89e27efe3749c461fd99aea81fe3a603788c9f0fe` |
| [IR 184](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/184.pdf) | J | 7,298 | 12 | 0 | `a5b4aa297116b2f5499a02e0ac37b656a436b21aedd61a2695fb16a483b13bd9` |
| [IR 185](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/185.pdf) | K | 8,603 | 2 | 0 | `a04883c2d378b77a5b047e53f80bbb5ecbe6f603fde67c11f7399a1cd85891b2` |
| [IR 186](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/186.pdf) | L | 6,388 | 2 | 0 | `045da2b90ed0d3f8522253302e4b1396720ec49549076c0ebe667f4d28e096f7` |
| [IR 187](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/187.pdf) | M | 6,539 | 2 | 0 | `f7c80adf0495d8abf0227c092f7b762b1e604e2d872b2ffc2018c6b12decae83` |

“Chart only” and “converter only” compare every position with glibc 2.44
`iconv` from EUC-TW to UTF-32BE, one input pair per call (with the plane
prefix for planes 2–7). A match required successful consumption and one
output scalar. For example, IR 183 row 65 cell 72 is printed but not mapped;
row 68 cell 48 is mapped but outside the registration. The packaged test
checks all 61,852 chart positions at first and subsequent use under five
tags. pyasn1 matched the framing of all 21 external examples (seven sets
under three tags); it is not the character-set oracle.

Register charts reviewed: [ISO-IR 6](https://itscj.ipsj.or.jp/ir/006.pdf)
(SHA-256 `216b009364866e7b26715af1a201826976a045a229c81c3a599ce0365f73252a`)
and [ISO-IR 102](https://itscj.ipsj.or.jp/ir/102.pdf)
(`a1848d1dab7fed4cf8e4c05561566b6b9d5aeac6be91e3b21e022f0d5f66f6ad`).
The six prohibited graphic positions of IR 102 are rejected. Its conditional
positions 2/3 and 2/4 remain receive aliases outside the read/write profile:
[T.61 (11/1988)](https://www.itu.int/rec/T-REC-T.61-198811-S/en) Figure 2
note 4 recommends the supplementary sending forms. The chart there shows
the Teletex service's high-half encoding. DER uses X.690's initial state and
lowest eligible register instead: [IR 103](https://itscj.ipsj.or.jp/ir/103.pdf)
permits G0, so `ESC ( v` followed by 2/6 and 2/8 represents the number sign
and currency sign. A bare A6 or A8 is not a substitute. The codec admits
the 53 spacing graphics and the 13 diacritics followed by a basic Latin
letter from T.61 Figure B-1 or by SPACE for the corresponding separate mark.
An underline must precede a graphic, which can itself be accented or SPACE.
An admitted control such as PLD may intervene after underline, but not between
an accent and its base. Changing G0 to select the base letter is supported.
DELETE is not accepted while a graphic is incomplete.
`UnsupportedRepertoire` means
the codec cannot validate that input, **not** that it is valid elsewhere.

GeneralString and VideotexString start with IR 1 in C0 (X.690 Table 3).
X.680 Table 8 gives the initial control repertoire, not a transport
protocol. ECMA-35 §6.4.2 represents a primary control as one code unit.
IR 1 admits 00–0D, 10–1A and 1C–1F directly, including NUL, BEL, device and
transmission controls and information separators. A DLE is not an escape
for the following DER character; a CAN cannot discard malformed input.
The remaining three cells are shifts and ESC. TeletexString starts with IR 106
and admits BS, LF, FF, CR and SUB there, plus PLD/PLU from IR 107 in C1.

GeneralString may select the same five IR 106 primary controls with
`ESC ! E` and return to IR 1 with `ESC ! @`. By ECMA-35 §8.5.1 a C0
designation also invokes the set; no shift follows it. The codec requires
immediate use and rejects redundant designations. Changing C0 does not
change either graphic register or C1. Neither a designation nor a BEL
or separator may interrupt a pending modifier. The packaged fixtures try
all 256 first-use octets after selection and restoration under each of the
five registered-string tags. Two external fixtures matched pyasn1 DER
framing, not validation of the control functions themselves.

All 13 primary control registrations in ISO-IR §2.5 have GeneralString
read/write examples. The additional subsets below list standalone data octets
in hex; none may interrupt a pending modifier. LS1/LS0 mean the two locking
shifts, not arbitrary following data: a usable graphic must follow each shift.

| ISO-IR | Standalone subset | LS1/LS0 |
| --- | --- | --- |
| 7 / 26 (newspaper text) | Both: 00–0A, 0D, 10–1A, 1D–1F; SCD (0C) paired with ECD (0B). IR 7 also: 0E–0F; 11–13 select fonts in IR 26. | No for 7 (upper/lower rail); yes for 26 |
| 36 / 74 | 00–0D, 10–1A, 1D–1F | Yes; 1C is not an information separator |
| 48 (bibliographic records) | 1D, 1E | No |
| 104 (minimum C0) | None. Its only control is ESC; the profile accepts an immediately used graphic or C1 designation on entry. | No |
| 130 (ISO 646 without shifts) | 00–0D, 10–1A, 1C–1F | No |
| 132 / 135 (videotex) | 07–0D, 18, 1E; IR 135 also 1A | Yes; address operands are described below |
| 134 (videotex) | 00, 08–0D, 11, 14, 18, 1E | Yes |
| 140 | 00–0D, 10–18, 1A, 1C–1F | Yes; 19 is SS2, not EM |

[ECMA-35 §6.4.2](https://ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf#page=21)
assigns ESC to every primary set. On a C0 change the decoder can therefore
use ESC first for any supported G0, G1 or C1 designation, including the
revision spellings of IR 168 and IR 124. It checks the entire designation
and its operand against the live registers. A second C0 change before use,
a redundant designation, or an unfinished multibyte character is not admitted.

These are not full newspaper, bibliographic or videotex application profiles.
For IR 7 and 26, the paired codec preserves formatting, line justification,
kill-word and typeface controls: it neither deletes a word nor changes a font.
The [IR 7](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/007.pdf) and
[IR 26](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/026.pdf)
registrations name SCD (0C) and ECD (0B) as the typesetting instruction
delimiters. The supported body is nonempty graphic text, not an opaque
typesetter program. A graphic-set change inside it remains active after
ECD. Neither nesting nor a change of control set inside the instruction
is admitted. Super-shift (1C, sheets 4.12 and 4.17) invokes one graphic from
the other designated set in GL, preserving the previous lock. The ordinary
two-register profile requires both G0 and G1. An ambiguous super-shift
after NSR does not default to G2. [ECMA-35:1980 §5.2 note 2](https://ecma-international.org/wp-content/uploads/ECMA-35_2nd_edition_january_1980.pdf)
identifies IR 36, not either newspaper registration, as assigning SS2.
IR 106 SS2/SS3 require a live G2/G3 and positions 21–7E (T.61 Annex A).
Videotex controls are not executed either.
The finite TeletexString and VideotexString lists do not gain any C0 designations.

T.101 cursor addresses in GeneralString are data, not graphics or display
operations. In IR 132, APS (1C) and NSR (1F) take exactly two bytes from
40–7F. In IR 135, APS takes two bytes from 20–7F or A0–FF. An interrupted
APS address is an error, not a request for terminal error recovery. IR 135's NSR
also resets the code registers (sheet 4.101). In its address field, two
graphic bytes end the field; a C0 or C1 in either slot ends it early and
is itself decoded under the restored sets. A dangling graphic is not a
complete address. The codec does not distinguish cursor positions on a screen.

After NSR, [T.101 Annex D §§D.4.3, D.5.3 and D.6.1.6.5](https://www.itu.int/rec/T-REC-T.101-199411-I/en)
puts primary text in GL and picture instructions in GR. The supported suffix
contains SPACE, primary text, DELETE, direct format/text controls (including
APS and repeat), additional resets, and structural forms for all 32
picture opcodes with either XY or XYZ operands. Only bytes in a half invoking the picture
set can supply its numeric operands. DOMAIN starts with a three-byte
coordinate width and a one-byte address width. Selective picture RESET
restores both widths when bit 1 of its first operand is set; it does not
change the register locks. An address, picture byte or DELETE is not a
spacing byte for repeat. FIELD without operands is valid; a third operand
is reserved. No display operation is executed, including waits or blinking.
SI/SO and the five ordinary ESC locks (n, o, ~, }, |) require immediate
use of the selected half. The byte 7F is DELETE in primary or supplementary
GL but a spacing cell in mosaic GL. Another NSR resets both locks and DOMAIN.
Direct IR 136 definition commands (80–84) accept bodies of complete,
supported items. END or another definition closes a body; the last body
must close before the string ends. DEF/DEFT restore their entry locks and
DOMAIN before the next item. DEFP, glyph and texture definitions retain
changes. Only consecutive glyph definitions omit the second name.
Names must be 20–7F, texture masks 41–44 and REP counts 40–7F
([IR 136 sheets 4.104–106](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/136.pdf)).
Earlier post-reset handling incorrectly accepted C0–FF as REP counts.
IR 108 still accepts the high-bit forms within its alternative coding system.
Registered G0/G1 graphic changes are admitted after reset; already-designated
sets, redundant locks and incomplete newly selected graphics are rejected.
Pending marks in a registered set use the same repertoire rules as before
NSR. This includes IR 142/156 accents, IR 142 underline, and IR 38/53/231
companion letters and spanning signs. The next cell must come from the
invoked set. A changed G0 must be used immediately; if SI is necessary it
must actually be a locking shift under the current primary control set.
An unfinished mark cannot consume a reset, END or a picture instruction.
The tables of admitted combinations below have not been enlarged.
C1 changes use the same registered control operands and
span delimiters as ordinary GeneralString. A span accepts actual characters
from the current registers, not the picture instructions that can occupy
the same byte positions. IR 135 NSR restores IR 136. All 13 C0 sets can be
selected inside or outside definitions after reset. The first control uses the new
set immediately. An IR 1 separator does not reset graphics or C1; likewise
the IR 7 rail controls do not lock G1/G0. DEF/DEFT restore the entry C0;
DEFP, glyphs and textures retain changes. Under T.101 Annex D §§D.6.2.2–4,
a stored-only macro does not execute its own designations at collection.
The decoder rejects stored text if a raw delimiter (80–85) would instead
be data under its changed C1. Alternative lock spellings and live macro
calls remain unsupported here.
This is a GeneralString control, not entry to the IR 108 alternative coding
system: `ESC % @` is not a return from NSR.

IR 134's APA
(1F) depends on the display dimensions; the codec does not guess whether
two or four bytes follow: for example, four 41 hex octets after APA could
be row 1/column 1 followed by two letters, or a single row 65/column 65
address. Use `GeneralStringProfile::for_ir134(rows, columns)` when the
protocol specifies its display. Both dimensions must be in 1–4095. If
either exceeds 63, both fields use two six-bit digits in most-significant
order. Otherwise each uses one. Digits are 40–7F hex. The normal display
profile requires one-based coordinates within bounds, not private row
zero or a switch to an alternative coding scheme. The agreement is local
to the value and preserved through designation changes and resets.
`BasicType::GeneralString` still rejects APA without an agreement.
See IR 134 sheet 4.96 and [T.101 (11/94) Annex C p. 237](https://www.itu.int/rec/T-REC-T.101-199411-I/en)
(part 2 PDF SHA-256 `bdf4c14adf77bb0577934076a0b39a392650681871730bce9b9e8ceb83a8a092`).

IR 134's RPT (12) is unambiguous: it takes one count byte from
40–7F after a complete graphic character (sheet 4.95). The codec preserves
the count and never generates copies. A pending accent, control, or previous
count cannot supply the preceding character. This is not the IR 136
repeat function, which specifies particular sets and a preceding byte.
SS2/SS3 require a designated G2/G3, not an available G0/G1; this is the
same canonical-register constraint as for IR 105 before an IR 135 NSR.
After NSR, SS2/SS3 invoke one supplementary/mosaic cell. Bit 8 is ignored
only on the shifted cell (§D.4.3.3), not on the primary base of an accent.
The profile rejects reserved mosaic positions and interrupted shifts.
When changing C0 after NSR, IR 36 (1C) and IR 140 (19) admit SS2 operands
in 21–7E. IR 132/134 (19 and 1D) admit the low-half supplementary or
mosaic cell; the IR 135 high-bit spelling is not inferred for another set.
In IR 36, 1C is SS2;
in IR 74 it is JIS C 6225 control extension, not SS2 or a separator.
The [IR 74 registration](https://itscj.ipsj.or.jp/ir/074.pdf) identifies
the introducer but delegates the command grammar to JIS C 6225:1979
(JIS X 0207:1979). Ordinary GeneralString returns `UnsupportedRepertoire`
at CEX. An explicit `GeneralStringProfile::STANDARD.with_japan_marc_cex()`
admits 1C 4E through 1C 53 only when IR 168 (JIS X 0208:1990) is active
in GL. The second byte completes the command: it is not the first byte
of a graphic or a free-form parameter suffix. The [source record and owner
decision](../docs/assurance/der-registered-string-worklist.md#b1b--japanese-control-extension)
carry only the missing table to v0.34.6, where it blocks full acceptance.

VideotexString starts with IR 73 already designated as C1. The codec
preserves its 31 single-octet display attributes (80–9A and 9C–9F hex);
9B is a sequence introducer, not a standalone attribute. The codec neither
renders the attributes nor checks whether they suit a particular screen.
GeneralString starts without a C1 set. To use IR 73, designate it with
`ESC 2/2 4/1` immediately before the first attribute. Designation also
invokes C1 (ECMA-35 §8.5.2); no further designation is needed.
An unused or repeated designation is rejected. This does not admit IR 73
for GraphicString, ObjectDescriptor or TeletexString.

GeneralString also accepts the following C1 subsets. Hex ranges list
standalone controls, not parameters. The codec preserves the octets; it
does not render a videotex page or apply bibliographic sorting rules.

| ISO-IR | Designation | Standalone octets (hex) | Other accepted forms |
| --- | --- | --- | --- |
| 40 (DIN 31626) | `ESC " E` | 8A–8C (fill and field references) | CUS, OSC, INC, post-reset SS2/3; non-sorting, annotation, item specification, keyword and explicitly ended permutation spans |
| 56 (UK videotex) | `ESC " @` | 80–9A, 9C–9F | ISO 6429 CSI; no implicit change of G0/G1 |
| 67 (ISO 6630) | `ESC " B` | None in this subset | Sorting join; non-sorting, annotation, sorting interpolation, secondary sorting, keyword and explicit or end-of-value permutation spans |
| 77 (ISO 6429) | `ESC " C` | 84–85, 88–8D, 93, 95 | CSI; CCH after a graphic; overlapping selected/protected ranges; SS2/3 after reset; private PU1/PU2 only by agreement |
| 124 (revised ISO 6630) | `ESC & @ ESC " B` | 8B–8C | The same spans as IR 67; the original edition does not have these partial-line controls |
| 133 (T.101 I) | `ESC " D` | 80–8A, 8E–8F, 99–9A, 9E–9F | Size, colour, flash, conceal and forward repeat; these and the standalone controls also work inside photo definitions |
| 136 (T.101 III) | `ESC " F` | 88–90, 95–9F | Spacing-byte repeats; macro, glyph and texture definitions with text, field attributes and repeats |

### T.101 supplementary control operands

[IR 133 sheets 4.90–92](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/133.pdf)
identify the controls. [T.101 (1994), Annex B §§B.3.2.1–9](https://www.itu.int/rec/T-REC-T.101-199411-I/en)
defines the Data Syntax I selectors directly, including inverted flash phases
absent from the earlier interworking table. Part 1 PDF SHA-256:
`86f32c0340be2c7e9803c8c9668a5d8107042b44351bd8d1e3934d243dc1b647`.
Bytes are hexadecimal:

| Control | Admitted operands |
| --- | --- |
| SZX (8B) | 41, 44 or 45 |
| COL (90) | 48–4F for transparent/reduced foreground; 50–5F for background |
| FLC (91) | 40–47 or 4F |
| CDC (92) | 40 or 4F |
| P-MACRO (95) | 40/41/42, one name (20–7F), then characters, supported graphic changes or admitted IR 133 presentation commands. Another definition or 95 4F ends it. The next definition must itself be complete. |
| RPC (98) | One count 40–7F, **then** a directly invoked G-set character. The codec also recognizes a single nonspacing prefix with an immediately valid base. Count 40 needs no screen dimensions to round-trip. |

Inside a photo body each display command consumes its own parameters.
RPC cannot use END or another control in place of its graphic operand.
Inside a photo definition the ordinary register rules apply to graphic
designations and shifts: a change must supply a graphic from the selected set.
After IR 135 reset the additional G2/G3 slots are available too. P-DEF and
P-DEFT discard local changes when the body ends; P-DEFP retains them, even
when a new definition follows without an intervening END (Annex B §B.3.2.9).
The body can change C0 or C1 for a supported command. C0 changes have the
same lifetime as graphic changes. After selecting a foreign C1, the body
must reselect IR 133 before its delimiter. A stored body cannot hide a raw
`95 40/41/42/4F` delimiter under a different meaning of 95, even if it
later switches back. A presented body interprets the bytes in the selected
set. IR 135 NSR restores the graphic registers and selects IR 136;
it neither ends the photo body nor permits picture instructions as text.
An explicit return to IR 133 is needed for the photo delimiter. A presented
reset also restores the initial picture operand width; a stored one does
not alter the enclosing width. A photo definition can enclose an IR 136
definition and vice versa. A new introducer of the active family chains
instead of nesting. A crossed boundary cannot close the suspended body.
The decoder holds two fixed frames; it checks each stored body's first
raw delimiter even while decoding the inner body. A picture instruction
belongs to the IR 136 context, never to the enclosing photo text. Annex B §§B.2.2 and B.2.4 distinguish
the DI/LI envelope and its transparent-mode photographic data units from
ISO 2022 character code. Selecting IR 133 does not switch the DER string
to that transport protocol: bytes 30 and 3F remain graphic positions, not
length-prefixed escapes for arbitrary bytes. The parser does not execute or
transmit macros. A name is a parameter even if its byte is 7F; that does not
make 7F a printable body byte. Direct photo text can include a complete
reviewed cluster (e.g. IR 142 underline, acute accent and letter). The
same three-part operand is not a single character for RPC. RPC checks assignment
in the active G0 or G1, including both bytes of a multibyte cell and both
invocation areas of a 96-position set. A saved set is not invoked. RPC
does not search through controls or designations to finish an operand or
accept a stack of marks as a single prefix. The ordinary decoder still
consumes the original bytes; the count never expands the input.

In [IR 136 sheets 4.103–109](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/136.pdf),
REP (86) and REPE (87) instead refer to the **preceding** byte. The supported
operand is an actual SPACE, an IR 6 graphic, an IR 128 spacing graphic
(21–3F or 50–7E), or an assigned [IR 129 mosaic](https://itscj.ipsj.or.jp/ir/129.pdf)
in the invoked left or right area. A command operand, the last byte of a
multibyte cell or a cell in an unrelated set does not qualify.
In a T.101 supplementary accent plus primary letter it is the **letter
byte** that qualifies, not the combined glyph. Only REP takes a count
(40–7F). A receiver ignores reserved EDC1–4 (91–94)
per sheet 4.107 and T.101 §D.6.2.8.3. That does not allow sending
them: §D.8.2.1(2) excludes reserved values from conforming interchange.
PRO (90) and UNP (9F) are preserved as field attributes, not access checks.

Before NSR, DEFM, DEFP and DEFT take a name (20–7F) followed by an empty body
or a sequence of text, graphic-set changes and supported IR 136 commands.
As after NSR, DEFM and DEFT discard local changes; DEFP, DEFD and DEFX
retain them. If IR 135 NSR occurs inside any of these five definitions,
validate picture operands in the reset registers and domain. At the first
raw END or new definition, a stored body returns control to its original
text decoder; a presented one continues with the active picture registers.
Temporary changes to C1 must return to IR 136 before END or
the next definition. Stored bodies reject raw 80–85 delimiters that would
be reinterpreted under a foreign C1. A backward repeat requires a spacing byte in this body: the name, a count,
a control or the last byte of a prior definition cannot supply it.
DEFD takes a glyph name (20–7F);
DEFX takes a texture identifier (41–44). Both accept the same body subset.
A definition ends at END (85) or at the next definition. One transition
changes the grammar: DEFD immediately terminating another DEFD advances
the glyph slot modulo 96, so the following byte starts its body, not a new
name. A DEFD after a macro or texture still needs its name. An empty glyph
or texture can terminate without IR 6 in the left area. The codec validates
the complete chain iteratively without allocating slots or executing text.
See [X3.110 §§6.2.3–4](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=118).
Definition does not designate a set. T.101 §§B.3.7 and D.5.5–6 require
the Macro or DRCS G-set for invocations. Neither the service designators
(7/10, 7/11 or their four-byte alternatives) nor the photo macro G-set
is registered for GeneralString under X.690 §8.23.5. Its IR 135 reset
also installs neither. Regression cases distinguish defining a glyph
from using it. In the separate IR 108 alternative coding system the
suite invokes and repeats all 96 DRCS slots. No visual result is inferred.

### IR 77 CSI operand profiles

[IR 77](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/077.pdf) and
IR 56 both delegate CSI (9B) to ISO 6429. Use the registration-era
[ISO 6429:1983 Tables 2–3 and §§5.3–5.4](https://cdn.standards.iteh.ai/samples/12780/7eb8ef45214c4029ab5d8a4fb75a58bd/ISO-6429-1983.pdf#page=9)
for the **58** assigned finals (43 without an intermediate, 15 with SP).
The earlier ECMA-48:1979 inventory of 51 missed HPB, VPB, HTSA, IDCS,
PPA, PPR and PPB. For parameter domains consult
[ECMA-48, March 1984 §8.2](https://ecma-international.org/wp-content/uploads/ECMA-48_3rd_edition_march_1984.pdf#page=34)
for the matching functions, not later additions to ISO 6429.
The respective PDFs have SHA-256 `f95e821ce95065a7fc38c96d73de89d11f80ea9f6dc7505db6565532db88a84e`
and `5153c01d64e7e4379289afe9d34df7877681a9489a478a6c3e72d9478d19cba4`.

Numeric zero, leading zeroes, interior omissions and omitted trailing
fields are checked against the function's defaults (§5.4.1). Spelling is
preserved, not normalized. Counts and identifiers are not parsed as machine
integers. Selective lists are checked to the last field but never executed.

| Forms | Operand rules |
| --- | --- |
| Table 2: @–G, I, L, M, P, S–V, X–Z, 60 hex, a, d, e, j, k | Single count or position with default, including horizontal and vertical backward movement. |
| H, R, f | Row and column with defaults. Three fields are invalid. |
| ED, EL, EF, EA | Selector list from 0–2. |
| CTC, TBC, DAQ, DSR, MC, SEE | Lists from 0–6, 0–4, 0–10, 0–6, 0–7 and 0–3 respectively. |
| SGR, SM, RM | SGR: 0–25, 27–37, 39–47 or 49. Mode: 1–7, 10–19 or 21; no default. The optional appendix convention for reserved mode 20 is not inferred. |
| DA | Decimal identifiers or the default request. No lookup or request is made. |
| REP | One count with default after a completed graphic, including SPACE. The 1984 §8.2.65 rule leaves a control predecessor undefined, unlike the 1979 wording. |
| Table 3: SP @, A, P, Q, R | One optional count or position, including all three page positions. |
| SP B, D | GSM takes two percentages with defaults. FNT takes a slot 0–9 and a decimal identifier. A trailing default may be omitted. |
| SP C, E, G, N | GSS/TSS require one positive size, SPI two, HTSA one or more positions without defaults. |
| SP F, H, I, O | JFY 0–8, QUAD 0–5, SSU 1–4, IDCS 1–2. SSU and IDCS have no default. |

Font and device identifiers are checked for syntax, not registry membership.
`GeneralStringProfile::with_private_iso6429` is an explicit agreement for
PU1/PU2 in IR 77 and private CSI in IR 56/77. A parameter string beginning
with 3/12–3/15 has private syntax within column 3. Private finals are 70–7E
hex with zero or more intermediate bytes (20–2F). The option does not
admit reserved standard finals or unframed data. These are control functions
for an application, not instructions to the codec. The default profile and
the other four string types do not acquire this syntax.

Outside CSI, STS and MW are standalone. CCH must follow a completed
graphic; both are preserved. SS2 and SS3 use post-reset G2/G3 with
21–7E operands. SSA/ESA and SPA/EPA can overlap (§6.6); each range must
contain text, not just a command payload. A control sequence does not
supply an operand for REP or CCH.

For DCS (90), OSC (9D), PM (9E) and APC (9F), the [1983 registration,
sheets 5 and 7](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/077.pdf#page=5)
assigns command bytes 08–0D and 20–7E. Unlike the printable-only description
in the 1979 ECMA edition, the registration explicitly includes the six low
bytes. These are byte positions, independent of the selected graphic chart.
The first other byte must be the eight-bit ST (9C); BEL, embedded ESC,
nested introducers and missing ST are not alternatives. An adjacent opener
and ST validate only the framing of an empty payload, not a device command.
Nothing is executed or sent to a device. Escape such values before displaying
them on a terminal.

### Bibliographic and IR 77 area spans

A span encloses nonempty graphic text in the current G0 or invoked G1.
The same decoder checks assignments, multibyte pairs and pending accents
inside and outside the span. Graphic designations and locking shifts must
supply their first graphic as usual; closing the span does not undo them.
A bounded bit set tracks open bibliographic attributes independently. This
permits keyword, annotation and filing ranges to overlap without treating
one kind of end as another. Reopening the same attribute is ambiguous;
IR 40 also excludes keyword or permutation information from item
specifications. IR 124 partial-line controls, IR 40 field references and
fillers can occur within text, but cannot supply the required graphic.
No control-set change is inferred within an open range. An end marker cannot
stand in for a missing second byte or the base of an accent.

PSB/PSE (9E/9F) preserve a permutation span without reordering it.
See [IR 40 sheets 4.26–28](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/040.pdf),
[IR 67 sheets 4.39–41](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/067.pdf)
and [IR 124 sheets 4.77–79](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/124.pdf).
IR 67/124 also assign CUS (87), a sorting join between successive strings,
and define a cyclic permutation when PSE is absent. The codec requires a
completed graphic before either CUS or an end-of-value PSB, and a complete
graphic after it. An immediately used C1 designation does not supply or
erase that left operand. For a cyclic permutation the suffix must be graphic
text through the end of this DER value. No interior catalogue boundary is
inferred. The earlier IR 40 profile still requires an explicit PSE.

[ISO 6630:1986 §§6.1–6.3](https://cdn.standards.iteh.ai/samples/13047/36b69a2d1e284fc4b6923c762faf297d/SIST-ISO-6630-1996.pdf#page=8)
shows CUS **before** the separator. An IR 67/124 separator is not
necessarily SPACE; the registrations also allow adjoining strings. We
preserve every supplied character, including a non-filing unit's own
trailing SPACE; the encoder never adds display padding. The identity
of a catalogue element and the choice of its separators are not in DER.
Reviewed SIST reproduction SHA-256: `9c1bb9d6bcadc1f1f73f755cf6fce1d14a696a43a0f976467e585059b1bdd787`.

For IR 40, CUS requires an actual SPACE between nonblank graphics.
A shifted 96-cell graphic at 20 is not that SPACE. OSC marks a break
between nonblank graphics, INC precedes a real character, and the control
set does not define the catalogue record to which TCI/ICI refer. SS2/3
select one assigned G2/G3 cell (21–7E) after NSR; an accent also needs a
base. Neither control authorizes a new register or an unassigned cell.

[IR 56](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/056.pdf)
defines display attributes including boxing and hold/release mosaic. The
registration's final note makes them line attributes, not paired character
payloads. The codec preserves them without simulating a device or
designating new graphic charts. Only CSI consumes further bytes; its
definition points to ISO 6429, so it shares the IR 77 sequence parser.

IR 105 is
still unsupported: both of its controls require an appropriately designated
G2/G3 operand. The [inventory analysis](../assurance/der-foundation/consumer/src/registered-sets.md#why-ir-105-has-no-positive-generalstring-example)
finds that every graphic entry in the pinned register has a lower designation;
none can be explicitly designated first into G2/G3. IR 135 NSR does supply
implicit G2/G3 operands, but does not itself specify the ISO 4873 Level 2/3
profile named in the IR 105 registration. The accepted
disposition is not a positive example or a change to the decoder.

GeneralString can instead designate IR 107 with `ESC 2/2 4/8`, or switch
between IR 107 and IR 73. TeletexString starts in IR 107. Besides the
single-octet partial-line controls, IR 107 defines CSI (9B hex); its suffix
is interpreted under [T.61](https://www.itu.int/rec/T-REC-T.61-198811-S/en),
not under Videotex. The paired codec checks seven presentation functions
(§§3.3.3.4, 4.2.4.2; Annex E §§E.3.2.2, E.4.2.2). After CSI, ASCII decimal
parameters precede the suffix below. `SP` is one literal space octet.

| Function | Suffix | Admitted parameter values |
| --- | --- | --- |
| Page format (PFS) | SP J | 0–3, 6–15; 4 and 5 are reserved |
| Graphic rendition (SGR) | m | 0 alone, or semicolon-separated selections from 1, 3, 4, 9, 22, 23, 24, 26, 29 |
| Horizontal spacing (SHS) | SP K | 0–6 |
| Vertical spacing (SVS) | SP L | 0–8 |
| Presentation direction (SPD) | SP S | 0, 1 |
| Graphic size (GSM) | SP B | First dimension 100; second 50, 100 or 200 |
| Character orientation (SCO) | SP e | 0, 2, 6 |

Omission selects the command default. For GSM an empty or zero field denotes
100 and the trailing default may be omitted (Annex D). Leading zeroes are
not accepted (§4.2.3.1). For SGR the default cannot appear in a list.
T.61 Annex D §5.4.2 does not impose a count or execution order on variable
lists. Repeated selectors, including cancel selectors, are preserved. No
display outcome is inferred. The input budget bounds the full scan.

The codec preserves the wire form. It does not negotiate optional terminal
capabilities, render a page, or claim that a size or direction is usable
with a particular page format. Tests exercise all single-digit/final pairs
with and without SP, default and multi-parameter cases, and wrong-set
rejection. Two new external fixtures independently matched pyasn1 DER
framing; that comparison does not validate T.61 syntax.

With IR 73 active, the reader and writer accept the 8-bit CSI introducer
(9B hex) only with a reviewed parallel Videotex function. [ETS 300 072,
Part 1](https://www.etsi.org/deliver/etsi_i_ets/300001_300099/300072/01_60/ets_300072e01p.pdf)
§3.3.2 identifies the parallel set by its designation; §§3.5.3–3.6.2
give the wire forms. The 28 single-digit forms select a colour table,
flash mode, marking, protection or scrolling action. For create/delete
scrolling area the profile admits `CSI upper;lower U/V` (no spaces), with
explicit decimal rows 1–999 and upper ≤ lower. Each row has one to three
digits; leading zeros may be present or omitted independently (§3.5.5).
The decoder compares the numeric bounds and the writer preserves their exact
spelling. Verifying the rows fit a particular screen is not part of DER.
The longest admitted CSI consumes nine octets including the introducer.
Serial-only stop conceal (`CSI B`), seven-bit aliases and arbitrary terminal
sequences are not admitted. ETS 300 072 §§3.5.2 and 3.6.2 also describe
screen/row and peripheral escape sequences; those are not ISO-IR
designations allowed by X.690 §8.23.5.1. No control changes the active graphic registers.

For IR 13 Katakana, designate G0 with `ESC ( I` and use positions 21–5F
hex. VideotexString, GraphicString, ObjectDescriptor and GeneralString
admit that set; TeletexString does not. Unlike IR 102, the Katakana set
has no graphic at 61 hex, even after an intervening display attribute.

The following sets also permit G0. They are admitted for VideotexString,
GraphicString, ObjectDescriptor and GeneralString, not TeletexString.

| Set | G0 designation | Graphics admitted (hex) |
| --- | --- | --- |
| IR 72, mosaics | `ESC ( d` | 40–5E, 60–6D, 70–7D (59) |
| IR 89, Arabic | `ESC ( k` | 21–72, 7B–7E (86) |
| IR 128, supplementary | `ESC ( 7/12` (final octet 7C) | 21–3F, 50–7E (78 spacing graphics); 40–4F only in the combinations below |

IR 128 column 4 uses the Data Syntax III repertoire. The codec admits the
13 diacritics on the Latin letters listed in Table 18 of ANSI X3.110-1983
(reproduced in [FIPS PUB 121](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf),
§7). Select the base letter from IR 102 or, for tags that admit it, IR 6.
All 16 marks also form repertoire characters with SPACE (Tables 26–27).
Those include grave, circumflex and tilde, unlike the IR 156 spacing rules.
The three Table 27 marks (vector overbar, slant, underline) on a non-SPACE base
are display combinations outside the enumerated repertoire (§7.1); the
IR 128 chart does not admit them. The IR 108 presentation option below is distinct. No display attribute or format effector may
interrupt an IR 128 mark before its base. The accent/overbar and GeneralString C1 fixtures also matched
pyasn1's DER framing; pyasn1 was not used to validate the repertoire.

[IR 108](https://itscj.ipsj.or.jp/ir/108.pdf) is a switch to an entire
alternative coding system (NAPLPS), not another control or graphic set.
X.680 Table 8 lists that entry for VideotexString and X.690 §8.23.5 permits
its escape sequence. The entry does not designate a G or C slot. Within
the switch, [ANSI X3.110-1983](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf)
§§4.3–4.4 and 5.1–5.4 define the default primary, supplementary and mosaic
graphics. Each admitted segment consists of `ESC % A`,
one or more complete items, then `ESC % @`. Primary cells span 21–7E hex.
With a 94-cell set in GL, unshifted SPACE and DELETE are defined even
in the first position. DELETE is not a spacing byte for REPEAT. The return restores the outer designation and invocation
state ([ECMA-35](https://ecma-international.org/publications-and-standards/standards/ecma-35/),
§15.4.2). No switch may interrupt a pending accent.

With the initial assignments, SS2 (19 hex) selects one Figure 8 supplementary cell:
78 spacing graphics or 16 marks that must be completed by SPACE or a
permitted primary letter (Tables 18, 26–27). SS3 (1D hex) selects one
of the 65 Figure 63 mosaics (20–3F and 5F–7F hex). A reserved position
is rejected, not substituted with SPACE. In the 8-bit environment (§4.3.3),
columns 10–15 select the same cells as columns 2–7 for the octet immediately
after SS2 or SS3. The codec preserves that octet. This rule does not apply
to the following base letter or change either active graphic area.

In the 8-bit environment, Table 2 and §4.3.3 allow LS2R (`ESC }`) and
LS3R (`ESC |`) to invoke the supplementary or mosaic set respectively in
GR (A0–FF). These shifts leave GL unchanged. With primary text in GL, after LS2R, C8 hex
followed by lowercase e is “ë” (§5.2); after LS3R, FF is a solid mosaic.
By default the codec requires an immediate, assigned graphic and rejects a repeated
lock to the already active set. Before the first lock the default GR is the
picture-instruction set, not a graphics shortcut; its admitted instructions
are described below.
The locks end at the standard return. The mixed package-external fixture also
matches pyasn1 DER framing, not independent NAPLPS interpretation.

Table 2 also defines LS2 (`ESC n`) and LS3 (`ESC o`) for low bytes (GL),
and SI (0F) for restoring primary text. The two areas are independent.
A supplementary mark must be followed by actual SPACE or an admitted
primary base letter, not merely a low byte with the same numeric value.
The primary base can use any slot, including an explicit designation
and a single or locking shift after the mark (§§7.2–3). Under LS3, position 2/0 is the blank mosaic and cannot serve as SPACE.
Under LS2, SPACE already has its ordinary meaning (§4.4); this profile does
not accept a redundant SI just to encode a spacing mark.

#### NAPLPS slot assignments

X3.110 Table 1 and §§5.1–5.4, 5.6 define the following designations inside
IR 108. Each is ESC, an intermediate byte selecting a slot, then a final byte
selecting the set. The earlier shift examples use the initial assignments.

| Set (final byte) | Slots | Intermediates, in slot order |
| --- | --- | --- |
| Primary (`B`), supplementary (`\|`) | G0–G3 | 28, 29, 2A, 2B hex |
| Pictures (`W`), mosaic (`}`), downloadable glyphs (`{`) | G1–G3 only | 29/2D, 2A/2E, 2B/2F hex |
| Macro names (`z`), stored references or local calls | G1–G3 only | 29/2D, 2A/2E, 2B/2F hex |

The compact default requires a changed assignment and immediate use of that slot,
directly or by a shift. Both byte areas see the same assignment if both
select the slot. SS2/SS3 may use a picture opcode only if it needs no numeric
operand. An accent base may be in the high half only if it selects primary
text. All 96 downloadable glyph cells are spacing references, even if a
terminal would display an undefined glyph as SPACE. The codec does not look
up glyphs. In DEF/DEFT, a macro name is a stored reference, not a call;
it cannot supply a known spacing graphic for REPEAT. See [local calls](#local-ir-108-calls)
for the supported invocation contexts. These are inner NAPLPS assignments;
they never redesignate an outer ASN.1 string register.

Use `VideotexStringProfile::with_presentation_sequences()` for the
presentation syntax of §§4.3.2–3, 7.1 and Table 27. Designations and locking
shifts may precede their first use or repeat an existing selection.
An intervening C0 cancels SS2/3; an incomplete shift cannot cross
standard return. Overbar, slant and underline can precede a complete
repertoire character, including an accented one. These are display
combinations, not new registered graphic characters. Neither profile
opts into unregistered, mutually agreed extensions (§8.2.1).

Within either IR 108 profile, NUL, transmission and device controls
(00–06 and 10–17 hex, §§6.1.4–6.1.6.1) may separate presentation bytes.
They do not consume operands, end a number, supply a graphic or
cancel an accent. For example, `A1 E0 AA C1 10 00 C2` still has two
one-byte coordinates. Preserve and charge the original bytes, including
on replay. This is not a rule for the outer switch or for GeneralString.

All eight format effectors from ANSI X3.110 §6.1.2 are accepted as data.
APB, APF, APD, APU, CS and APR (08–0D hex), and APH (1E) are single
octets. APS (1C) requires a row and a column byte, each in 20–7F or A0–FF.
They encode coordinates 0–95 independently of the graphic sets. The decoder
rejects an interrupted address instead of applying a terminal's error
recovery. It never interprets either operand as a new control or executes
a cursor movement, screen clear or other display action.

The direct eight-bit text and blink controls in Figure 65 (§§6.2.7–8) are
also accepted. REPEAT (86 hex) takes one count byte in 40–7F or C0–FF;
REPEAT TO EOL (87) has no operand. Both must immediately follow a spacing
graphic or SPACE. Neither a cursor coordinate nor a previous repeat can
supply that graphic. The standalone controls at 88–8F and 95–9E preserve
the graphic selections. No repetition or display operation is performed.

**Reset and re-entry.** X3.110 §6.1.6.5 distinguishes NSR (1F) from selective
RESET: NSR restores the inner graphic designations and both invocation areas.
Each coordinate may come from 40–7F or C0–FF. A graphic pair with either
byte from 20–3F or A0–BF is consumed without positioning. A non-transparent control in either slot
terminates NSR and is parsed with restored state, even if it is the ESC of
the standard return. BEL, CAN and SDC (§6.1.6.2–4)
are preserved at item boundaries, not executed. Standard return restores the
outer Videotex coding state, not the inner locks. Segments may recur. In the default profile, when
a previous segment exited with a non-default slot assignment, lock or DOMAIN format, the next must begin with
NSR: the interpretation then does not depend on an implicit re-entry reset.

**Picture instructions.** In default GR, WAIT (BD) requires DC followed by
one or more interval bytes in C0–FF (X3.110 §5.3.2.8, Figure 28). Selective
RESET (A0) takes zero, one or two such numeric bytes (§5.3.2.9, Figure 29);
a third is reserved. The next nonnumeric byte starts a new item. Neither
instruction supplies a preceding graphic for repeat, changes the invocation
state, or causes a display operation or delay in the codec.

In the same right-hand set the codec accepts DOMAIN
(A1), POINT (A4–A7), LINE (A8–AB), RECTANGLE (B0–B3) and FIELD (B8).
See [ANSI X3.110-1983 §§5.3.2.2 and 5.3.3](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf).
The coordinate width defaults to three bytes; a DOMAIN header in C0–FF
selects one through eight and applies even to its own optional pixel-size
operand. Bit 6 selects XY or XYZ without changing that byte count.
§5.3.2.2.4 defines the wire mode, not complete 3D rendering.
The same field widths apply after IR 135 NSR (T.101 §D.5.3.2.2.4). The final coordinate can be short. SET and LINE/RECTANGLE still
need a second operand for each start. FIELD admits zero operands (unit
screen), one (dimensions) or two (origin and dimensions). Selective RESET
restores the default format only when its first operand requests DOMAIN
reset; NSR always restores it. Reading validates operand boundaries, not
screen positions or geometry. Writing never appends implied zero bits.

TEXT (A2) and TEXTURE (A3) select presentation attributes rather than
encoding text characters. TEXT has a two-byte fixed operand (one byte is
also admitted under the short-operand rule); TEXTURE has one fixed byte.
Both may then carry one dimension operand, up to the current coordinate
width. Extra numeric bytes are reserved. These checks cover Tables 6–13
and Figures 16 and 19; they do not load a font or apply a texture mask.

The palette controls follow [X3.110 §§5.3.2.5–7](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf).
SET COLOR (BC) without data denotes transparency; otherwise it accepts
successive colour specifications, including a short final colour. SELECT
COLOR (BE) takes zero, one or two addresses; the last may be short. The
profile rejects reserved excess data. Addresses use the single-value DOMAIN
width (1–4), not the coordinate width (1–8). BLINK (BF) without data
denotes cancellation. For a nonempty BLINK the profile requires an address
and both ON and OFF interval bytes; the final start-delay byte may be
omitted. Additional processes follow a complete record. The codec neither
consults a palette nor runs a timer. After LS2R or LS3R, LS1R (`ESC ~`)
can switch GR back to the picture set. By default the next item must use that set;
the left graphic lock and DOMAIN stay unchanged.

SO (0E) selects G1 into GL; its first instruction must use a low opcode
(20–3F). Numeric data may come from GL (40–7F), GR (C0–FF), or both,
but only while the corresponding half invokes G1. An octet from an active
graphic chart cannot finish a picture operand. DOMAIN and the operand rules
are shared between halves, and SI restores primary text without changing GR.

X3.110 Table 2 also assigns `ESC k/l/m` to LS1R/LS2R/LS3R respectively.
By default they must change and immediately use the selected set, just like their
usual spellings. Under §4.3.3, the supported C1 controls (including
PROTECT and UNPROTECT) can be sent directly or as ESC followed by 40–5F.
Both spellings have identical operands and preserve the original bytes.
An escaped END cannot end the IR 108 segment. EDC1–4 remain reserved (X3.110 §§6.2.8.3, 8.2.1(2)).

DEF, DEFP and DEFT MACRO (80–82) accept a name in 20–7F or A0–FF.
DEF and DEFT validate shifts and picture formats privately. DEFP
retains those changes in the surrounding stream. END (85) or a new definition
closes the current one; stored state is restored before the new name is read.
An empty body spells deletion. See below for the additional check when
the caller uses different registers.

DEF DRCS (83) takes a glyph name from the same range; DEF TEXTURE (84)
takes mask A–D (41–44 or C1–C4). The body may be empty (clear), or use
the same supported presentation items as the surrounding segment: text,
shifts, controls and picture instructions. Character-set designations,
locks and DOMAIN changes remain active after END. A return to the outer
coding system cannot stand in for END. Consecutive DRCS
commands advance the glyph slot and do not take a second name
(X3.110 §§6.2.2–5). No glyph, texture or display is created.
These are structural checks, not support for arbitrary presentation code.

#### Local IR 108 calls

[X3.110 §5.5](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=110)
and [§§6.2.2–4](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=117)
distinguish definition, presentation and transmission. The codec borrows up
to 96 body slices per session (two machine words each), indexed by the low
seven bits of the name. No output expansion, device state or transmission
is involved. The first direct or escaped definition delimiter ends the
body; standard return cannot substitute for it.

For example, in `1B 6F 21 80 21 40 85 0F 41 1B 2E 7A 19 21` inside the
segment, the mosaic chart has no cell at 40. DEF stores that byte. SI
restores primary text before the G2 reference, so the body now reads as
`@`. Without that call the definition lacks a valid interpretation and
the codec rejects it. A DEF that cannot be checked at entry must be checked
before its name is replaced, deleted, cleared or its session ends. DEFP
must already be valid at definition time. A DEFT reference does not change
the caller's presentation state. RESET clears the names only when the second
operand requests it ([Figure 29](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=77)).

Segment, glyph, texture and DEFP calls check complete presentation items
in the caller's registers and DOMAIN. The name currently being installed
by DEFP is undefined during that presentation; a reference to it has no
effect, including through another name. A subsequent call can no longer
use that exception. CANCEL (§6.1.6.3) unwinds the active calls, preserving
prior changes. A previously unresolved skipped suffix must still validate
locally. Deletion or redefinition invalidates all cached transitions, not
just the directly changed name.

The iterative decoder supports 96 distinct active names, rejects active
cycles (§5.5 assigns loop control to the application), and keeps one
completed transition per name, keyed by input state. It never writes expanded
bytes. A replay requiring another scan consumes the entire body length
before the scan begins. External DEF/DEFT declarations are charged when
loaded. The default budget is eight times the contents length, saturating
at the maximum machine word. An explicit `VideotexStringProfile::new`
budget can tighten but never exceed eight times the combined length of
the contents and supplied dictionary. This is separate from the framing work limit.
Unknown names and split operands are rejected. A terminal picture command
cannot extend its numeric run into caller bytes. A name is not a REPEAT
operand. Tests compare all three-name graphs and transmit masks against
reachability, and require exactly 381 replay octets for a 96-name chain
with a shared child at every level.

ECMA-35 §15.4.2 restores the outer code state and does not specify a
terminal session. The default agreement starts a new session at each
entry, with the NSR guard described above. `Fresh` explicitly restarts
without that guard; `Retain` carries names and decoder state only to a later
segment in the same string. `with_definitions` provides checked initial
names, never a live device. Exact output does not include that dictionary.
Use matching agreements when reading and writing.

#### Additional picture operands

The remaining geometric opcodes in default GR have the following structural
checks ([X3.110 §§5.3.3.3, 5.3.3.5–6](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf)):

| Opcode (hex) | Admitted operands |
| --- | --- |
| AC–AF, ARC | An intermediate point is required; the end can be omitted for a circle. SET variants need an explicit start. Extra coordinates are retained as spline data. |
| B4–B7, POLYGON | This profile requires at least three encoded or implied vertices: the start (explicit for SET) and two displacements. Closure is implicit. |
| B9, INCREMENTAL POINT | Packing count 1–48 and enough six-bit numeric data for at least one colour. No palette lookup or pixel expansion. |
| BA–BB, INCREMENTAL LINE/POLYGON | One full-width step operand and a nonempty move string. Two-bit moves are read high bits first. A zero move needs a modifier; a polygon's null draw-flag toggle still needs another modifier. The next opcode cannot complete a move. |

These are encoding checks, not guarantees about positions, screen boundaries,
intersection or fill. No renderer or geometry buffer is needed.

Nonempty contents and explicit standard return remain requirements of this
profile. Unsupported invocation and operand spellings and arbitrary payloads
are not validated or executed. The packaged tests check all 256 octets both
as first and subsequent text under each of the five registered string tags,
every proper nonempty prefix of a literal segment, and restoration of the
outer registers. They also check SS2/SS3 operand charts and all 4,096
mark/base byte pairs for each operand spelling. Both low- and high-byte
diaeresis/mosaic fixtures match independent pyasn1 DER framing;
pyasn1 does not validate NAPLPS.

All five types also admit IR 150 Greek primary, designated by `ESC ( ! @`.
The 90 sending positions are 21–7E hex except 52, 5A, 60 and 7A.
For capital sigma, use 53; sheet 3.489 note 2 describes 52 as a receive
compatibility spelling, not a sending form. Where IR 103 is admitted, its
acute and diaeresis may precede the Greek letters listed in T.61 Figure
E-2. The figure's combined diaeresis-with-acute uses a service-specific
position absent from IR 103; it is not admitted by this profile.

**G1 in the two halves of the code table.** X.690 Table 3 initializes G0
in the left half (GL), but specifies no initial right-half (GR) invocation.
For the following registrations, G1 is the lowest available register. On first
use in GR, this profile accepts `ESC - Fbyte`, then LS1R (`ESC ~`), then the
first assigned high byte. On replacement, the new designation immediately
takes effect: no second LS1R. Neither a G0 change nor a C0/C1 control resets
G1. A new string inherits neither register from its predecessor.

Alternatively, GeneralString, TeletexString and VideotexString have primary
control sets that support LS1 (0E) and LS0 (0F). After designation, LS1
invokes G1 into GL. The GR chart below then applies at octets 80 hex lower,
including the cells normally occupied by SPACE and DELETE. LS0 restores
the previous G0; a later LS1 reuses G1 without another designation.
Each shift must be followed by a character it makes available. Designating
a different G1 while it is active needs no shift. If LS0 has restored G0,
designate a different G1 and invoke it with LS1 for GL or LS1R for GR.
Conversely, while G1 is active in GL, a new G0 designation followed by LS0
can introduce the first graphic of that G0 without first emitting text
from the old G0. A missing shift, incomplete graphic or redundant designation
is rejected. LS1 and LS1R can invoke the same G1 in both areas, in either
order. Replacing G1 then replaces the chart for both. LS0 restores only GL;
GR remains in effect. A duplicate shift or a first use in the wrong
area does not count as a fresh selection.
GraphicString and ObjectDescriptor
have no primary control set for explicit LS0/LS1.
See [ECMA-35 §§7.3, 8.3 and 14.3](https://www.ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf).

| Set | Final designation byte | Assigned GR octets (hex) |
| --- | --- | --- |
| IR 126, Greek (1986, not IR 227) | F | A0–FF except A4, A5, AA, AE, D2, FF |
| IR 129, supplementary mosaics | } | A0–BF and DF–FF |
| IR 144, Cyrillic | L | A0–FF |
| IR 153, basic Cyrillic | O | A0, A1, AD, B0–EF, F1 |
| IR 156, supplementary Latin | R | A0–FF except A4, A6, C0, C9, CC, D8–DB, E5; assigned column C entries are nonspacing |
| IR 164, Hebrew supplementary | S | E0–FA (27 letters) |

TeletexString excludes IR 129; the other four reviewed string types admit it.
VideotexString excludes IR 156; the other four admit it. The IR 156 chart
has 73 standalone graphics and 13 nonspacing marks. A mark needs a permitted
IR 6 base letter or, for ten marks, SPACE. To encode a spacing grave accent,
circumflex or tilde, use its single IR 6 byte, not a two-byte composite.
IR 156 has no nonspacing underline. ISO 6937 Table 4 retains C2 67 for
lowercase g with cedilla, rather than CB 67. Across 689 letter/SPACE
pairs, iconv's ISO_6937 decoder agreed on acceptance except for those two
lowercase-g encodings; the codec follows Table 4. A mixed IR 156 fixture
matched pyasn1 byte for byte for DER framing.
All five admit IR 126, 144, 153 and 164. Tests check all candidate first octets
and replacements against the registry charts, G0/G1 coexistence and a new
value's initial state. The mixed-register Videotex fixture independently
matched pyasn1's DER framing; that comparison does not validate shift rules.

GraphicString, ObjectDescriptor and GeneralString also accept the following
ten G1 registrations. Neither TeletexString nor VideotexString lists them
in X.680 Table 8. All cells A0–FF are assigned except in IR 109, where
A5, AE, BE, C3, D0, E3 and F0 are unassigned. Equal sets of occupied cells
do not make two designations interchangeable: for instance, A4 in IR 100
is a currency sign but A4 in IR 203 is a euro sign.

| Reviewed registration and chart | G1 final | SHA-256 of PDF |
| --- | --- | --- |
| [IR 100, Latin-1](https://itscj.ipsj.or.jp/ir/100.pdf) | A | `1d164454ddee76421e301f31f7731eb276ef45082985ec889bce056ae294e8d0` |
| [IR 101, Latin-2](https://itscj.ipsj.or.jp/ir/101.pdf) | B | `4dc235ba18e97f8b38de3d2f597c02d213d0747ce8dae79784f495f3c8c4b962` |
| [IR 109, Latin-3](https://itscj.ipsj.or.jp/ir/109.pdf) | C | `d6f075f7d88f9651e0e4389546afbb41033707f84f195cad3df2fef51be2e8aa` |
| [IR 110, Latin-4](https://itscj.ipsj.or.jp/ir/110.pdf) | D | `f9a3caf8c0166f6a7d268534d26de23c3b56b44b34da445a62309d6b8f08ea52` |
| [IR 148, Latin-5](https://itscj.ipsj.or.jp/ir/148.pdf) | M | `17198c7995edf0e91be0a909a951b1ea11d2cc300b42db4d27f5cbb4989aeae4` |
| [IR 157, Latin-6](https://itscj.ipsj.or.jp/ir/157.pdf) | V | `83c4be0aff8d90df226201c4ecb3e875cddce05555d1c5c269a8517b8d0b2cc6` |
| [IR 179, Baltic Rim](https://itscj.ipsj.or.jp/ir/179.pdf) | Y | `24a6acdc01137324ed2e259137d1c021161e23bb78c6054ae0e1eee8fa33842c` |
| [IR 199, Celtic](https://itscj.ipsj.or.jp/ir/199.pdf) | _ | `5387c92766e35be8a243966778ebe08a55301b3119ed13044da5ad4879002f36` |
| [IR 203, Latin-9](https://itscj.ipsj.or.jp/ir/203.pdf) | b | `1b3f6d2186d06192e35262481d691b5631e38005b3a109eacadd876747b66144` |
| [IR 226, Romanian](https://itscj.ipsj.or.jp/ir/226.pdf) | f | `3c58952af9299a239c844e3412a1f4204d883a149157922faed6d54dce831ea5` |

The package tests exercise all 43 × 43 first/replacement combinations
for every byte and string tag. All 960 chart cells for the ten Latin sets
also agree on occupancy with Python's ISO-8859 parts 1–4, 9–10 and 13–16.
This compares assignments, not Unicode conversion or ISO 2022 shift rules.
The three new literal fixtures independently matched pyasn1 DER framing.

Five more G1 designations are limited to GraphicString, GeneralString and
ObjectDescriptor. The tests compare the public constructor with the charts
at first use, after a graphic, and after replacing another set. GeneralString
also checks every position with G1 invoked on the left. No display ordering,
normalization or Unicode conversion is performed.

| Registration | G1 final | Assigned positions | SHA-256 of PDF |
| --- | --- | ---: | --- |
| [IR 127, Arabic](https://itscj.ipsj.or.jp/ir/127.pdf) | G | 51 | `a1f39da50af8a502e9e73b91c7a0e9367f7491cb1ccf27add1da77a0efe09b8c` |
| [IR 138, Hebrew (1987)](https://itscj.ipsj.or.jp/ir/138.pdf) | H | 58 | `3f98eef13f011052ead3aed35148668f55333381d4fa7a29cbd12cc2000b784a` |
| [IR 166, Thai](https://itscj.ipsj.or.jp/ir/166.pdf) | T | 88 | `1a7d1adc6e444161d3f9df67ef03b5720fec8e74835ae6f2da6b7d38966a2224` |
| [IR 198, Hebrew (1998)](https://itscj.ipsj.or.jp/ir/198.pdf) | ^ | 60 | `acbf5b215a37a343e90f849106b118f532ab9c35340e27a1768382930c8f3aba` |
| [IR 227, Greek (2003)](https://itscj.ipsj.or.jp/ir/227.pdf) | i | 93 | `ed5b5f344df82a46b14c83b9d27f915d927b48024e0401fc82e1a90bd406a7dd` |

Across all 480 positions, an independent run of Python's ISO-8859 parts
6, 8, 11 and 7 matched the compiled reader, except for FD/FE hex under
IR 138: the modern Hebrew codec assigns direction marks, but the original
chart leaves these cells empty. IR 166 includes no-break space at A0.
IR 227 adds A4, A5 and AA to the earlier Greek chart. pyasn1 matched the
three package-external Arabic, Hebrew and Thai/Greek fixtures byte for byte
(DER framing only).

| Reviewed authority | SHA-256 of PDF |
| --- | --- |
| [IR 58](https://itscj.ipsj.or.jp/ir/058.pdf), GB 2312-80 | `77b1bcace2e51efa8bb4d72e5318fe34df1705e3ca73ed5d7b2eea14445f19d8` |
| [IR 42](https://itscj.ipsj.or.jp/ir/042.pdf), JIS C 6226-1978 | `f3ef6fd4f2c126b3477e0763a713dcff14373fc7d3ee121c397b3283380ff2d3` |
| [IR 159](https://itscj.ipsj.or.jp/ir/159.pdf), JIS X 0212-1990 | `3b3516c5f03a04bebc1188ce133849d9f40d1022176086b5dabac44b26b8d28e` |
| [IR 149](https://itscj.ipsj.or.jp/ir/149.pdf), KS C 5601-1987 | `42bd9c7c09367c956ba79d2c1768c85947693500fdf437b9a77346885618f03b` |
| [IR 156](https://itscj.ipsj.or.jp/ir/156.pdf), sheets 3.515–519 | `9caa48885c537b64fa81247094ed2b1185b67d4a48af69c61d9aa09eb88bf8a2` |
| [IR 87](https://itscj.ipsj.or.jp/ir/087.pdf), JIS C 6226-1983 | `6fe5fc6a4812c0561600f95a9e153ae78eeb439df5766b45436982532220d6db` |
| [IR 165](https://itscj.ipsj.or.jp/ir/165.pdf), CCITT Chinese, corrected 1994 | `b9d78988933ad38e47758b5b2b9eb52c339a881a39b9fda1ec5adce303b6c0ac` |
| [IR 168](https://itscj.ipsj.or.jp/ir/168.pdf), JIS X 0208-1990 | `d7ac0c3919d4052c925b7dc0e4cbc64318fe6bf6445668d58368c4524d6adcdb` |
| [ISO/IEC 6937:1994](https://www.unicode.org/L2/Historical/EdHart-X3L2-Arch-2004-02-12/Iso06937/ISOIEC6937-1994.pdf), §8.3 and Table 4 | `83341bf4408cbd5b1c0a58a10cb8222b4575dc3e0ee6f234b1a46af9f1258b2f` |
| [IR 150](https://itscj.ipsj.or.jp/ir/150.pdf), sheets 3.484–489 | `e4376786764aee5a1d0d4f18acbec2c58b41bdec5c70eac01438390588eba25e` |
| [IR 164](https://itscj.ipsj.or.jp/ir/164.pdf), Hebrew supplementary set | `26ae725a3fcf4d2c18cb7073c17749b1734685510f25ebd4eec554247948ca11` |
| ECMA-35, 6th edition | `cd812a506f93bf44e0e6058fe423144c4dea8a64fbc96589cf99bcbe32fc1bf4` |
| [IR 126](https://itscj.ipsj.or.jp/ir/126.pdf) | `5441b45d25a2cf4a9d929336dc8f3c7f314800af7aed175930c7c6e57f895f76` |
| [IR 129](https://itscj.ipsj.or.jp/ir/129.pdf) | `fe65b23482cace6a79ec2cc737021219f54b901e07565d193e69a44a14008dae` |
| [IR 144](https://itscj.ipsj.or.jp/ir/144.pdf) | `74b1bc5e54c560be793465ff2da2ea990adf235b34c776b754c72d0a4bb26af4` |
| [IR 153](https://itscj.ipsj.or.jp/ir/153.pdf) | `a25d2580e049b1df4f253ac4c91c38479f1bbed786268f41a665dc7fcd831a16` |
| [IR 72](https://itscj.ipsj.or.jp/ir/072.pdf), sheets 3.243–247 | `c43170614d715948be0e54fa54ec155aa450089c80a18a8e8a8aba82d5c549f6` |
| [IR 89](https://itscj.ipsj.or.jp/ir/089.pdf), sheets 3.282–286 | `8b43137d704287f1dfbb402897aaa5f1d64961eac041ae3da3230c25f94ef4ca` |
| [IR 128](https://itscj.ipsj.or.jp/ir/128.pdf), sheets 3.405–410 | `a629988ff419cc356bda9e5159dcbf66ca4eb4dca3f13e0b5a9a5f2a0a91b762` |
| [IR 13](https://itscj.ipsj.or.jp/ir/013.pdf), sheets 3.56–60 | `b2cc1da46271d83cfe16fe246117d69194c2bd2f72efb1c86f3ebcb7b2c4d638` |
| [IR 73](https://itscj.ipsj.or.jp/ir/073.pdf), Videotex attribute control set | `0fe49cc55e6605de82620af286009162bd8597cfb82b4700faf0a8e01072add2` |
| ETS 300 072 (Nov. 1990), Part 1 §§3.3.2, 3.5–3.6 | `ed84fa56a75a201e21c758470c0a5e5ba8a4bd22f124ae48224cae54043d46ec` |
| T.61 (11/1988), §§3.2.2, 3.2.3.8, 4.1.3.1, 4.2.4 and Figs. 2, B-1 | `968bcf0d70b7119a72371ac6963c0bb4f554650a1012b91e5825aa95a0492d40` |
| IR 103, sheets 3.340–345 | `2ff7c375803a8956ce1f17cba575d7ec1690173ec55388987a251e1501fa3622` |
| [IR 1](https://itscj.ipsj.or.jp/ir/001.pdf) | `1d6398070b774ae474e1fc5c35500f0026e96827ba23b96ba954e2b5ea2e67f8` |
| [IR 7](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/007.pdf) | `cc3114499c787850c469965cb11c4d30bcd3786e68581ac78805d51271e275c5` |
| [IR 26](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/026.pdf) | `d8a6add9e240cbd7f8da683fdecdcf894a19ce879cfb05a6613945fcde300d5b` |
| [IR 36](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/036.pdf) | `9a5752dc6dd08e17db01a20e72100c188f7db5a847ac3d1991968b97ead3db0c` |
| [IR 48](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/048.pdf) | `945191d6abe1db3851785070602bb641db6a55f810a6fe586dc50fb2f2c9f64b` |
| [IR 74](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/074.pdf) | `9d2cee7067e7085e175d07ed76a5438693aee622ff9acc79b41b72f4492ddd10` |
| [IR 104](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/104.pdf) | `e31a609838f36cf4b2e9fc844937606180cd142c4b5b45c36b911d21922ed3d1` |
| [IR 130](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/130.pdf) | `0860a2ee6301ff079496db32378e7b5edf577921a9be37c89a397bf3ce2a01f0` |
| [IR 132](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/132.pdf) | `2aef31f1aba9864953f016d61a82fbdb2cae189a973d07094bb80740e5010619` |
| [IR 134](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/134.pdf) | `98e4f8c030799fce15f8812125802d88426ee1e61c76c072801bf778340db6d7` |
| [IR 135](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/135.pdf) | `f5dfa9dc496c417a0a6b7e317d6d0950f395fc32bb00ffe6f3516284c7ab41f3` |
| [IR 140](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/140.pdf) | `bc19a99982ae3e7b68f19dfe8890bc5e8e61fa3a0c388cf3d2e4cc819a21c1b7` |
| [IR 106](https://itscj.ipsj.or.jp/ir/106.pdf) | `931c1af754d534f789ffab071da5f8e68490918ede9b5b653bafcd744a8324f8` |
| [IR 107](https://itscj.ipsj.or.jp/ir/107.pdf) | `307deeb539d0bdb3cd2b3f3fb2c88a8584a7d4ca309961a7e6649db21bc8ec93` |
| [IR 40](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/040.pdf) | `e00af8cbf8d79fdbf0a09e0311377ecad43192b804f7d1e5725633a64b7100d1` |
| [IR 56](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/056.pdf) | `8b74f65d59243b77fde777e332eacdd013189b0df8c772cd793115b298bc588a` |
| [IR 67](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/067.pdf) | `32873dbbd5abbb1b897797d8238002504603f3f23153cf6a994b5600e720001e` |
| [IR 77](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/077.pdf) | `5c50b3cd3558272fdb6a7ca2c4a639890e6c87fac3c3e69ea0ce5db24caab1df` |
| [IR 105](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/105.pdf) | `4ada65cca9ae4353b3d4f20fc45c5b0a559943ada8271a6aaef6ebb9cc0b760c` |
| [IR 124](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/124.pdf) | `f55f11ade65fc9987147b73d532927c2daa516f94ee393bb88cf42ac3e5000ba` |
| [IR 133](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/133.pdf) | `a828af34a6d0fa3b218b279c74510da561e73e80b96237f9792a0d95059faec7` |
| [ITU-T T.101 (1988), Annex A mappings](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-T.101-198811-S%21%21PDF-E&lang=e&type=items) | `eb8ddc1c90d68b4723151eacda51a2b67b50e48b2d82875722eb88972a2a7d58` |
| [IR 136](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/136.pdf) | `679ff8c97f43da25b76911c2db981e5a19d2273cc3553e1fdd0a18a98c826c81` |
| FIPS PUB 121, ANSI X3.110-1983 §7, Tables 18, 26–27 | `e5699eec8e4d7588692b2b28f1d5264ec95a95e8e8601aa0559f70dea1812ad3` |
| IR 108, NAPLPS (graphic and format-effector subset) | `a8cddba2f023f29976b8521ff8c38db89fc588a3666558cc4eec34d75f567533` |

The [packaged tests](../crates/brynja-encoding-der/src/asn1/basic/registered/tests.rs)
check every initial octet under each tag, each possible first graphic after
the reviewed single-byte G0 designations, and exact output and failure boundaries.
The mixed Greek/Hebrew and Greek acute fixtures matched pyasn1's DER framing.
The 27 Hebrew letter positions also agreed with Python's ISO-8859-8
mapping; this compares the letters, not the rest of ISO-8859-8 or its shifts.
For IR 89, iconv's ISO-IR-89 decoder independently agreed on all 94 candidate
graphic cells. A mixed IR 72/89/128 VideotexString wire fixture also matched
pyasn1's DER framing byte for byte.
The 94 candidate Katakana cells also agreed with Python's Shift_JIS
single-byte mapping after adding the high bit (63 assigned). The independent
pyasn1 DER encoder reproduced the Katakana GraphicString and mixed
attribute/Katakana VideotexString fixtures; it does not validate repertoire.
Five wire fixtures agreed with the independent pyasn1 DER encoder; that
comparison checks framing and byte preservation, not repertoire validity.
Four further control/supplementary fixtures matched pyasn1 framing; separately,
iconv's T.61 decoder mapped the two service code positions A6/A8 to U+0023
and U+00A4. This does not test DER escape placement.

An independent iconv T.61 comparison covered 689 service-form pairs (13
diacritics × 52 letters and SPACE). Acceptance agreed except for five pairs:
T.61 lists lowercase g with acute rather than cedilla, and permits grave,
circumflex and tilde with SPACE. The packaged tests follow T.61 at those
positions. The converter was not used as an oracle for ISO 2022 designation.

### Remaining 96-position G1 registrations

The following 22 registration sheets supplied the final bytes and code charts.
Together with the previous 21, they give each section 2.3 registration a
packaged read/write example for GeneralString, GraphicString and ObjectDescriptor.
They do not expand TeletexString or VideotexString.

| Registration sheet | Set | Final (hex) | PDF SHA-256 |
| --- | --- | --- | --- |
| [IR 111](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/111.pdf) | Latin/Cyrillic | `40` | `955199508d28d4070af9a1b3a1b84586a7de5cb1c46e2812d1bb7d694d9eb2d0` |
| [IR 123](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/123.pdf) | Canadian supplementary graphics | `45` | `f08c8e4da7e4799998ed0390412522307046006ebb3d379458a15e6a6301dfca` |
| [IR 139](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/139.pdf) | Czechoslovak set | `49` | `0661bb430d800b8e43e7a271e55da59321883f733f7b5a8e016f644cdbf655a7` |
| [IR 142](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/142.pdf) | Latin supplementary graphics | `4a` | `3f10ecc9645efc3a52b6244c342c015a2ff02409f647dd6de462a10c38e0f076` |
| [IR 143](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/143.pdf) | Technical symbols | `4b` | `2b8b323c3a31201474088aa97ddab9f5199921697df2275dd5a6dfea4ef20a82` |
| [IR 152](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/152.pdf) | Residual ISO 6937 characters | `4e` | `6e12a8f1009bc4bc30ef042e369a85cf33facdd3b3b2909019cd57c5eb641406` |
| [IR 154](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/154.pdf) | Latin-1/2/5 supplement | `50` | `cb76940b8bea13e56914e8807404b66893690d71989eb732758126f5490bbe5c` |
| [IR 155](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/155.pdf) | Box drawing | `51` | `3129dcde79e90bb3391c1c8b2625ef531bbf5901626e37e669a55f46661d82bf` |
| [IR 158](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/158.pdf) | Sami supplement | `58` | `7e3415e76bd846ae008e6edd6d54b766e0f3af74674c8c3017f2da6dbb4335d9` |
| [IR 167](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/167.pdf) | Arabic/French/German | `55` | `f75cbe8fb92d6e89a6ff6b22d7ffe27cd63c7cec6cc92044e24a3f6fa018febc` |
| [IR 180](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/180.pdf) | Vietnamese | `5a` | `a02cf84237d0344f2ef1d09f125a4fa5ea5464bdf1d90bd8e537bac04c9090a0` |
| [IR 181](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/181.pdf) | IEC technical set 1 | `5b` | `64ff12a2897e0fd168f78cf96c634892893ae072f354f26fb988bfabfa08e1ad` |
| [IR 182](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/182.pdf) | Welsh Latin-1 | `5c` | `0297cb3ad672b1c0b2d029eb73737e65a83761ffa64345e882e796504179c918` |
| [IR 197](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/197.pdf) | Sami supplementary Latin | `5d` | `e82e67620127ca19141a760c5ebc8825086320f396d5d2605dcce3b2c460868a` |
| [IR 200](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/200.pdf) | Uralic Cyrillic | `60` | `90f53ea33e9579fa29ca78c1129ce124afc0e3b9f24becc5661837095f905221` |
| [IR 201](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/201.pdf) | Volgaic Cyrillic | `61` | `477ccb741a2fbc301904dca8e08c86dcdfea6c65013de6682a20575fbd5d30e2` |
| [IR 204](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/204.pdf) | Latin-1 euro variant | `63` | `1f977b009890884c2781002202ab2a889f5ecfd71da897a0db22a46b73206710` |
| [IR 205](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/205.pdf) | Latin-4 euro variant | `64` | `d51a888fc6082cd1e85b4d23aa251c8acac7c9715ff38fafad1b9f4dd77611e5` |
| [IR 206](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/206.pdf) | Latin-7 euro variant | `65` | `7d62506b3d917d48bb43d1fe04a8577e671ce66f364c5bd66691a16258bd2b45` |
| [IR 208](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/208.pdf) | Ogham | `67` | `751bc198e21b6ec5aae1fd5b9ca6884b5501cdca8d4412d85c6a475461dc022a` |
| [IR 209](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/209.pdf) | Sami supplementary Latin 2 | `68` | `69b94409bb5a733b3674e573d37f76a12dfe850a685f6bb8646096aaeda827e8` |
| [IR 234](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/234.pdf) | Latin/Hebrew | `6a` | `3f39ec74580d025aa81979ab67812632fa10916fda6338c8ecede623a34b2b84` |

IR 142's 13 accent prefixes accept their assigned basic Latin letter pairs
with IR 2 or the same letters in IR 6. All thirteen also accept SPACE. Under
[ISO 6937-2:1983](https://cdn.standards.iteh.ai/samples/13467/bc4b11f99ffb4f11a07d28e4969d7689/ISO-6937-2-1983.pdf),
the two-byte spacing grave, circumflex and tilde are deprecated alternatives;
the 1983 edition explicitly permits them. Preserve them in IR 70, 90
and 142. They are separate from the IR 156 rules in the 1994 edition.
X.690 §11.4 concerns designation and invocation, not transcoding to IR 6. The 1983 Table 4
codes small g with the acute prefix (C2 67), not CB 67. Across 689 letter and
SPACE pairs, system iconv (`ISO_6937-2:1983`) differed on those two g pairs
and accepted the deprecated tilde plus SPACE. The codec preserves encodings
without converting them to Unicode.

IR 142's non-spacing underline prefixes one complete graphic: SPACE, a
graphic in IR 2 or IR 6, or an admitted IR 142 spacing character or accent
sequence. An accent still needs its own valid base. A lone or repeated
underline, an intervening control, or a switch to an unrelated repertoire
cannot complete it. The codec preserves the bytes; it does not render underlining.

IR 167 assigns FATHATAN through SUKUN to cells 6/11–7/2 (GR bytes EB–F2).
The registration's sheet 3.548 lists each as a graphic and prescribes no
base or mark order. The contemporary [ECMA-114 (1986), §7](https://ecma-international.org/wp-content/uploads/ECMA-114_1st_edition_june_1986.pdf#page=7)
likewise lists the marks individually. The three broad string types preserve
the encoded marks, including an isolated mark; this is not a rule about
Arabic spelling, glyph positioning or Unicode normalization. Cells 7/3–7/10
remain unassigned, and neither TeletexString nor VideotexString admits IR 167.

IR 158 sheet 3.556 assigns the acute accent and high ogonek at 2/0 and
3/0 with no operand. [RFC 1345's latin-lap table](https://www.rfc-editor.org/rfc/rfc1345#page-76)
independently identifies the acute as the spacing character; its *letter*
rows differ from the final registration, so they are not used as an oracle.
The [historical account of the high ogonek](https://unicode.org/mail-arch/unicode-ml/Archives-Old/UML013/0211.html)
also distinguishes this sign from a combining diacritic. The codec preserves
both single cells without assigning a Unicode equivalent. The registration
lists a G1 designation in addition to the G2/G3 use described for Latin-6.

IR 180 tones require a preceding eligible vowel as described below.
Unassigned cells remain invalid. No shaping, text layout or Unicode
conversion is performed.

IR 234 registers its direction marks, embeddings, overrides and pop as
individual **graphics**. They are not ISO 2022 shifts or DER delimiters.
GraphicString, GeneralString and ObjectDescriptor preserve their bytes in
logical order. The sheet refers display implementations to
[UAX #9, rules X7–X8](https://www.unicode.org/reports/tr9/#X7):
an unmatched pop has no display effect, and a paragraph ends an outstanding
embedding. Neither requires rejecting the encoded value or adding a pop on
write. Display or identifier policies can impose tighter restrictions.

[TCVN 5712:1993 §§4.4, 4.7 and 5.2](https://thuvienphapluat.vn/TCVN/Dien-dien-tu/TCVN-5712-1993-Cong-nghe-thong-tin-Bo-ma-chuan-8-bit-ki-tu-Viet-906726.aspx)
defines a composite as a base followed by its combining tone and calls
for an ISO 2022 escape. For DER we interpret that within the registered
G-set, not as permission for a private per-letter escape. [IR 180
sheet 3.774](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/180.pdf)
has only G1/G2/G3 designations. X.690 §§8.23.5.1 and 11.4 select G1
(`ESC - Z`) and prohibit repeating its designation while active.
ECMA-35 §6.3.3(b) allows the registered combining graphics without a
separate presentation command. For example, IR 6 A, `ESC - Z ESC ~`,
B0 represents À; later IR 6 A and IR 180 B0 need no second ESC.
A tone byte without the designated, invoked chart does **not** suffice.

Sheets 3.776–778 encode 16 uppercase combinations directly (Ă, Â, Ê,
Ô times grave, hook, tilde, acute). The remaining 44 use a single tone:
B4 alone on those four bases, or B0–B4 on IR 6 A/E/I/O/U/Y or IR 180
Ơ/Ư. The packaged matrix checks every candidate chart cell, including
after NSR, not just those twelve bases. GNU iconv's TCVN5712-1:1993
mapping for the shared graphic bytes and Unicode NFC agreed on all
60 results. Neither tests VN2 escape syntax or national file formats.
VN1's C0/C1 assignments are not substitutes for these missing VN2 spellings.

All 43 designation finals matched the archived index. pyasn1 0.6.5
round-tripped all 129 literal DER encodings (43 sets × 3 tags); this checks
framing and byte preservation, not repertoire. For the six new registrations
with matching system iconv names (111, 139, 143, 155, 197 and 209), all
576 high-byte assignment decisions agreed with iconv.

For the three broad string types, the [IR 59 CODAR-U chart](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/059.pdf)
(SHA-256 `fcbf4dfa7d522a9332ef6cd1cb73c7ab2531fdccbbd1b330dca2bd7e47d23862`)
assigns all 94 graphic positions. Sheet 3.209 lists 19 signs at 41–53 hex:
the barred and unbarred forms and shadda/vowel combinations have separate
single codes, with no wire operand specified. The decoder preserves these
distinctions; it neither checks spelling nor joins letters for display.
The [1982 Eurab account, figures 5–10](https://epizodsspace.airbase.ru/bibl/inostr-yazyki/esa/bill/1982/1982-30.pdf#page=65)
illustrates the distinction between encoded input and contextual display;
it is not a replacement code table for IR 59. The [IR 68 APL chart](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/068.pdf)
(SHA-256 `c07da20254a648cdfc79e15a0ed4757163a6766943e375f16b2f1893228fb1f4`)
admits all 94 individually encoded graphics. Its printing notes describe
overstriking symbols; the codec preserves bytes, not a rendered APL glyph.
Neither designation extends TeletexString or VideotexString.

### Coverage and remaining work

The [implementation checklist](../docs/assurance/der-registered-string-worklist.md)
groups the remaining repertoire and control work and defines when to freeze the candidate.

The [external consumer](../assurance/der-foundation/consumer/src/lib.rs) checks
one or more literal encodings for every primitive tag assigned to v0.34.2
(8 tags) and v0.34.3 (22 tags). For each it decodes the wire, constructs from
contents, and writes both results back to the exact expected bytes. This
answers “is there a working read/write pair for this tag?”, not “are all
values of this type supported?”.

The [registration inventory](../assurance/der-foundation/consumer/src/registered-sets.md)
accounts for 155 G/C set entries. Of these, 154 have package-external
witnesses. IR 105 has no first use in the pinned GeneralString environment
and is not counted as a positive case. The pairing matrix checks 89 G0
examples × 43 G1 examples × five tags in three sequences, including
restoration of G0 with the right-hand invocation intact.

| String family | Registered sets and limits |
| --- | --- |
| TeletexString (20) | Uses the 14 named registrations, the service's initial registers and the admitted rendition controls. |
| VideotexString (21) | Uses the 17 named registrations. IR 108 covers all 32 picture opcodes in GL and GR, XY and XYZ coordinates and bounded macro calls. Separate locks and Table 27 overlays require the presentation option. Neither profile executes terminal commands. |
| GraphicString (25) and ObjectDescriptor (7) | All 132 graphic registrations; no C0 locking shifts. ObjectDescriptor uses GraphicString contents. |
| GeneralString (27) | All 132 graphic sets, 13 primary and nine usable supplementary control sets. Parameterized controls need their explicit context. IR 74 CEX is limited to the explicit six-command JAPAN/MARC profile. |

See the [machine-checked inventory](../assurance/der-foundation/v0.34.3.toml)
for rule-level status. A witness for a registration does not authorize
other commands or imply that a private agreement is known.
Tags 8, 11, 16, 17 and 29 belong to the separate v0.34.4
schema milestone. Before tagging v0.34.3, freeze the package, run the target matrix on both compiler endpoints,
and complete the hostile-codec pentest and normal release gate. Full DER
acceptance remains a separate v0.34.6 decision.
