# Component Verification Status

For package availability, see the [official crate directory](../README.md#workspace).
The evidence below describes specific builds and milestones. Publication
does not expand any verification claim.

## Shared ASN.1 type model (v0.36.0 candidate)

The [packaged tests](../assurance/asn1-schema/README.md) passed 14 cases
on each of five platforms with Rust 1.90.0 and 1.100.1. Both compilers
also checked the library for Cortex-M. These checks cover public
declarations and structural recursion, not a compiler or encoded data.
The model is internal, without a façade route or registry publication.

## JIS C 6225:1979 control extensions (v0.36.0 candidate)

Rust 1.90.0 and 1.100.1: the [shared selector sweep](../crates/brynja-encoding-asn1/tests/contents.rs)
and [seven DER cases](../crates/brynja-encoding-der/src/asn1/basic/registered/tests/jis.rs)
passed on Linux x86-64 and under QEMU for Linux ARM64 and RV64. The
[joint package test](../assurance/cer-foundation/acceptance/src/joint.rs)
exercises all 52 assigned commands in one message across a CER segment
boundary, BER reassembly and DER definite-length encoding. All 16 exported X.690 test
binaries (eight import configurations per compiler) passed under QEMU
on Linux ARM64 and RV64. Windows x64 MSVC was cross-linked and macOS
ARM64 compile-checked, not run natively. Cortex-M checks are compile-only.
These checks cover syntax, not display, interoperability
with a Japanese device, independent review or a new campaign.

## HKDF and the X.690 public checkpoint (v0.35.3)

The [20 packaged HKDF executables](../assurance/hkdf-public-api/v0.35.3-platforms.tsv)
passed five tests each on Linux x86-64, ARM64 and RV64, macOS ARM64 and
Windows x64 MSVC. Each host ran both modern import paths for Rust 1.90.0
and 1.100.1. These are portable functional checks, not timing measurements,
enclave runs or independent validation. Separate [optimized cleanup checks](assurance/hkdf-public-api.md#compiled-cleanup-v0353)
cover all ten modern identities on Linux x86-64. The modern HKDF timing
results cover SHA-2 only, not the four SHA-3 identities.
See [the test contract](assurance/hkdf-public-api.md#sha-3-coverage-and-limits).

The [signed v0.35.2 milestone](../release-notes/RELEASE_NOTES_0.35.2.md)
closed joint acceptance of [DER, BER and CER](x690.md) after the scoped
DER schema and guarded writer, shared ASN.1 extraction, and BER and CER
reader/writer releases. The v0.35.3 checkpoint verifies the original records
and unchanged inputs; it does not claim nine new one-hour runs.
That published checkpoint supports only the six-pair JAPAN/MARC agreement.

## DER extended values (v0.34.3, internally tagged)

The [packaged tests](../release-notes/RELEASE_NOTES_0.34.3.md) cover the nine
existing string and time profiles and the exact binary, decimal and special
REAL encodings in both directions. OID-IRI fixtures cover both high tags,
path boundaries, and a repertoire check over all non-ASCII scalars. DATE,
TIME-OF-DAY and DATE-TIME have paired wire fixtures, plus a calendar-cycle
and exhaustive six-digit clock spelling check. DURATION tests distinguish
notation from wire input, check final-unit precision and cover all 728
nonempty combinations of absent, zero and nonzero calendar and clock units.
General TIME clock and duration-only fixtures check tag 14 separately from
the compact types, and exercise 20,200 signed offset spellings.
General TIME date fixtures cover all seven date forms, precision when
combining a date with a clock, and a 400-year leap-day and ISO-week reference
checked in unsigned, negative and expanded-year notation.
Interval fixtures check the four interval forms, compatible endpoint precision,
recurrence boundaries and numeric offset inheritance. No schedule is expanded.
Registered-string fixtures test all initial octets and first cells after
reviewed G0 designations separately for five tags. For the six additional
section 2.2 sets, this includes 7,680 first-cell cases, transitions between
sets, and rejection of isolated ANSEL marks. Separate package tests sweep all
29 combining cells against all possible next bytes in IR 231 and IR 6,
and verify the matching second half and both letters for spanning marks.
The external fixture round-trips both spanning forms and rejects mixed
halves and a base in the wrong register. A separate test checks all 29 × 29
ordered mark pairs; the packaged example of circumflex above and dot below
also rejects the reversed order. For both spanning marks the suite checks
all 121 combinations of no lower mark or one of ten lower marks on each
letter, using both ANSEL and ASCII bases. The packaged consumer rejects
a mixed pair of halves and a nonletter under a marked right half. The original 18 wire
witnesses (six sets × three tags) also matched pyasn1 DER framing. GNU iconv
accepted all 94 Cuban graphic cells; the IR 232 mapping independently
confirmed its 61 assigned cells. Neither check validates designation syntax.
The packaged machine-readable string tests use the seven registration charts
to check all 256 first-use octets under each tag, subsequent GL positions
and every pair of designations. External reader/writer tests preserve the
literal bytes, including IR 95's single reverse solidus at 25 hex.
The same tests cover the three INIS sets (IR 49–51); independent iconv
decoding agrees on all 282 occupied or unassigned graphic positions.
The four Cyrillic charts (IR 37, 54, 146 and 147) use the same byte and
transition tests. In the amended IR 54 chart, 4/15 is empty and 5/15
is assigned. Independent iconv decoding agrees on all cells of IR 37 and 54.
For NATS, chart tests cover every first-use byte, subsequent GL positions
and all transitions among the four sets. GNU iconv also accepts all 94
graphic positions in each primary set; the secondary sets use the ISO charts.
The mosaic chart tests check the same G0 designation against the 59 IR 72
cells in VideotexString and the 92 IR 173 cells in the broad string types.
Locking-shift tests verify that this distinction survives restoring G0.
IR 70 and IR 99 tests cover each column-4 position with SPACE and at end of
input, and all 13 Latin accents against both cases of all 26 letters. Greek
IR 150 tests sweep all 94 base positions, including rejection of capital
iota and upsilon after IR 70's combined accent. The external DER consumer
round-trips an IR 70 Greek pair and IR 99 spacing and Latin forms.
The six Greek charts have packaged byte and designation-transition tests.
The bibliographic Greek tests distinguish unsupported forms from unassigned
positions. For IR 55 the package tests sweep all 256 candidate base bytes
for every admitted prefix and selected invalid orders, on designation and
after a letter, across all five string tags. External reader/writer fixtures
preserve a capital with diaeresis, a three-mark small alpha, and a marked
omega immediately after a shift back to IR 55. They do not test rendering.
For each chart's two numeric signs the tests check all 256 candidate operand
bytes at first and later use across all five tags. The external reader/writer
round-trips both thousands-sign orders, including a change of designation.
For all eight IR 31 capital breathing marks the package tests sweep all
256 possible following bytes at first and later use under all five tags.
The external fixtures exercise rough rho immediately after restoring G0
and distinguish IR 31's breathing from IR 55's thousands sign at byte 35 hex.
The IR 38, 39, 53 and 90 tests use the published chart columns to check
all first bytes, subsequent graphic positions and switches among the four.
Separate cases distinguish non-spacing marks from unassigned cells.
For IR 38 and 53 the span tests sweep the two letter slots and the
right-half slot, reject each nonempty truncation of the valid fixtures,
and reject mixed charts. The external reader/writer round-trips both
spanning signs across designations as well as a pair using IR 53 IJ/ij.
The IR 38 public API matched all 29,120 accept/reject decisions for 28
candidate marks, 52 letters, four base designations and five tags against
the Unicode 3.2 witness recipe in the release notes. The package fixtures
preserve acute, trema and dot below; negative cases distinguish middle bar
from umlaut, direct umlaut letters from composites, and IR 21 from IR 6.
The IR 53 single-accent test checks all 28 mark positions against all
52 ASCII letters, both companion designations and all five string tags.
The by-letter expectations cover 158 case-paired combinations and four
case-specific spellings, with a separate wire identity for diaeresis and
umlaut. A separate public GraphicString API sweep matched all 2,912
accept/reject decisions against the Unicode 3.2 witness recipe in the
[release notes](../release-notes/RELEASE_NOTES_0.34.3.md). This checks
the selected repertoire, not all linguistic uses of an accent. Archive fixtures include
horn, comma below and circumflex below; they reject a wrong base or chart.
For two IR 53 marks, the packaged test sweeps 40–5B hex in both positions
against A–Z and a–z. It checks both the above/below and the two-above subsets;
separate cases check truncation, interruptions, a third mark and wrong
registers. For the two-above subset a public API sweep matched all 94,380
decisions against the two pinned encoder tables: 11 × 11 mark pairs,
52 letters, three chart/companion combinations and five tags. The archive
fixtures round-trip both orders of macron/diaeresis on U and reject a
wrong caron order or an umlaut substituted for diaeresis.
For IR 90, the accent tests cover 13 prefixes, SPACE and both cases of all
26 Latin letters in IR 2 and IR 6. The external fixture round-trips the
underline, accent and base designation without changing the bytes.
The CODAR-U and APL tests check all first bytes and subsequent graphic
positions, including all 19 CODAR-U vocalization signs on designation and
after alif. Switching from each sign to Katakana admits its first graphic but
rejects an unassigned cell there. The archive round-trips barred and unbarred forms.
For IR 180, the 12 uppercase vowels by five tones are checked under all three
broad tags: 16 direct forms are admitted and none of the 60 bare base–tone
pairs substitutes for a registered composite escape.
An independent check against system iconv's TCVN5712-1 G1 mapping and Unicode
normalization matched all 16 cells and five tone names. This verifies the
shared assignments, not the composite escape for VN2.
The twenty ISO 646 variants are tested for all 400 pairwise transitions
under each of the five tags, including rejection when the second designation
repeats the first. Tests cover every first-use octet and every graphic position
after a valid first use. For IR 2, 25, 121 and 122 they also check each
graphic on both sides of BACKSPACE, including designations and G0 restoration.
For the four national charts, 13 chart/mark combinations are checked with
all 52 ASCII letters in both orders under all five string tags. Additional
cases distinguish a true BS from cursor movement, and a plain base from an
already accented letter. External fixtures check exact bytes in both orders.
GNU iconv independently mapped all 94 spacing cells for IR 25, 121 and 122:
for the selected combinations, ç is at 5C and é at 7B in all three, and
IR 122 also has É at 5E. This checks direct alternatives, not DER ordering.
The tests distinguish
single-octet controls from code extension and check that controls preserve the
current G0 set. The packaged tests check each of the 13 diacritics against
52 Latin letters and SPACE, and verify exact output for an underlined
accented letter with an intervening control. Katakana tests cover every
first octet after designation under all five tags; Videotex fixtures check
that display attributes leave the graphic set unchanged. The CSI tests check
all 65,536 parameter/final byte pairs under initial and designated IR 73,
plus scrolling-row lengths, ordering, truncation and interrupted graphics.
The packaged fixtures preserve leading zeros in both scrolling commands.
Two fixtures also matched independent pyasn1 DER framing, not control semantics.
The IR 108 tests cover every byte in the first and subsequent positions of
a default primary-text segment and verify that the outer registers survive
the return switch. Re-entry tests exercise default and shifted exits,
explicit resets, unfinished second segments, and 512 consecutive segments
under the input budget. Tests distinguish a selective RESET's 4,096
two-byte parameter combinations from NSR's coordinate and invocation rules.
The packaged consumer also preserves a multi-interval WAIT without executing it.
Designation tests enumerate every final octet for each of the seven slot
selectors in X3.110 Table 1. They check a slot active on both sides, the
actual source of an accent base, all 96 downloadable glyph references,
and which single-shifted picture opcodes need no operand. Re-entry tests
also distinguish restoring a designation from merely changing a lock.
The geometric instruction tests check every two-dimensional DOMAIN format
and all eight coordinate widths, including short final operands, missing
second operands and the two distinct reset rules. External fixtures check
exact bytes and reject a partial SET and LINE without its end coordinate.
The SO tests compare all 32 picture opcodes against the default GR decoder
using low, high and mixed numeric bytes; negative cases switch one half to
mosaics so it cannot complete an operand. NSR tests enumerate the graphic
row/column pairs (all 36,864 graphic-byte combinations) and exercise control
interruptions, restored state and the first item after a mixed pair. Stored and transmit
macro definition tests enumerate every byte as name and as body byte,
including explicit END, empty bodies and rejected incomplete items.
All 32 C1 positions are checked in direct and escaped form, with identical
inputs before and after the control. Tests compare all three alternate
right-hand locks with their usual spellings, require complete termination
of a 512-definition chain, and compare picture instructions in glyph and
texture definitions with the same instructions at top level. Tests also
check inherited DOMAIN width after END and consecutive DRCS slot selection.
Glyph and texture fixtures mix text, shifts and controls with picture data.
They check that END retains the active character sets, that NSR resets them
without closing a definition. Macro fixtures distinguish DEF/DEFT from DEFP
using character-set designations, left-hand locks, picture widths and
return/re-entry. They check both explicit END and chained definitions from
non-default state; incomplete operands and segment return inside a body fail.
The six macro-set designations are tested against every possible operand in
stored, presented, glyph and texture bodies. A reference can be stored
without a matching definition; a live call requires a known local name.
The packaged public codec checks 96 names × six slot selectors × three
definition forms, each with a matching and a mismatched reference. The
standalone tests also chain all 96 definitions before a single END, vary
the invocation charts and all eight operand widths, and exercise 4,096
calls against a 4,096-byte body. They check the macro-clear bit over all
4,096 RESET operand pairs in three invocation layouts. Deletion, redefinition,
unresolved payloads, indirect references and a change of state between
calls have rejection cases. These are parser tests, not terminal output tests.
Arc and polygon tests check implicit versus explicit start points at all eight
widths. Incremental tests check all 64 packing-counter codes and enumerate
all 4,096 two-byte move payloads separately for line and filled polygon.
Package-external examples round-trip the accepted instructions and reject a
truncated colour specification and a polygon with an unfinished modifier.
These checks do not compare rendered images.
All 4,096 full TEXT header combinations and all 64 TEXTURE headers are
accepted in package tests; size operands are checked at each DOMAIN width.
Palette tests cover all 32 two-dimensional DOMAIN headers and the lengths
through four complete BLINK records. They distinguish single-value addresses
from coordinates, exercise both reset rules, and check that LS1R restores
picture instructions without changing the left graphic set or address width.
External fixtures preserve the exact bytes and reject excess SELECT COLOR
data and a truncated repeated BLINK.
For SS2 and SS3 the tests check every operand byte at first
and subsequent use under all five tags, and every possible byte following
each of the 16 supplementary marks in both low- and high-byte spellings
(8,192 mark/base cases). The packaged consumer checks exact wire preservation
and rejects a high-byte accent base. The two right-hand locks are tested
against the same charts, including first use, persistence across primary
text and single shifts, replacement, all 4,096 mark/base byte pairs, and
restoration of outer graphics. The left-hand locks also check all 256 first
operands under all five types, persistence across right-hand and single shifts,
and all 4,096 mark/base byte pairs on return to primary text. The external
consumer checks a mixed-area round trip and rejection of a base letter in
the wrong set. For cursor addressing, the package tests all 65,536 ordered
operand byte pairs under all five string tags. External fixtures check exact
round-trip bytes and reject a return switch where a column byte is missing.
Repeat tests cover all 256 count bytes after each of 15 prefixes, including
spacing graphics, controls and cursor coordinates. The external consumer
round-trips both repeat commands and rejects a repeat after a cursor address.
These checks do not qualify display behaviour, drawing or macros.
For primary controls the packaged tests check all 256 first-use bytes after
IR 106 selection and IR 1 restoration under all five tags. A mixed GeneralString
fixture keeps Katakana G0, Hebrew G1 and IR 73 C1 active across a C0 change.
For the other 11 C0 registrations the packaged suite enumerates all 256
first-use bytes under all five tags, then tests complete escapes and the four
G0/G1 paths affected by locking shifts. The external reader/writer round-trips
a literal for every §2.5 entry, including an actual ESC use for IR 104.
It also round-trips 1,820 combinations: each of the 13 C0 changes followed
by each of the 131 explicit graphic and nine C1 inventory witnesses. These
are codec regression checks, not an independent implementation comparison.
For IR 7 and IR 26, SCD/ECD tests enumerate every candidate single byte
in a selected Katakana chart. They distinguish an IR 26 shift from an
IR 7 typeface change, check that a changed graphic chart persists after
ECD, and reject nested, unfinished or empty instructions.
For IR 132 APS/NSR and IR 135 APS, the tests enumerate all 65,536 row/column
pairs both as first and subsequent uses. Negative cases cover truncation,
unfinished graphics and address forms belonging to a different registration.
The packaged IR 132 consumer checks all 32 primary positions in four contexts:
first and subsequent use, with and without IR 135 reset. Before reset SS2/SS3
lack a designated operand; after reset the same shifts can select graphics.
For IR 134 repeat, the package tests all 256 counts after 21 prefixes. A
completed multibyte or accented graphic can precede a repeat; the final byte
of a cursor address, control sequence or earlier repeat cannot. The external
IR 134 witness round-trips the maximum count without expanding it.
For IR 135 NSR the standalone suite checks all byte pairs at first and
subsequent use, every one-byte suffix after a reset, tag scope and truncation.
It distinguishes restored primary text, picture instructions and C1 controls
from three different pre-reset assignments. At each of eight operand widths
the SET-and-LINE test checks 0–32 data bytes both before and after a second
reset. A 4,096-reset chain checks iteration and rejects a truncated last reset.
Both post-reset single shifts are tested with every byte; mixed sequences
check accent completion, repeat eligibility, and that GL/GR and DOMAIN do
not change. ARC through FIELD are tested at all eight coordinate widths,
including empty FIELD, short final operands and excess numeric bytes.
After NSR, the packaged tests require an accepted minimum example for
each of the 32 picture opcodes and reject each shorter operand prefix
in GR, GL and with both halves active. Separate cases check WAIT's fixed
byte, colour packing, BLINK and SELECT address widths, unfinished motion
modifiers, persistence of independent locks and their restoration by NSR.
For each post-reset definition command and for REP, the suite compares all
256 operand bytes against the registered and alternative-system ranges.
Mixed cases distinguish stored and presented changes to locks and DOMAIN
at END and at a following definition. A 6,144-definition chain requires
a final END; an escaped END and incomplete picture or accent are rejected.
The package consumer replays all 132 graphic-registration witnesses after
NSR through both reading and construction, preserving the exact encoding.
For explicitly changed single-byte charts it also compares each isolated
cell with ordinary GeneralString, including G1 on both the left and right.
The paths share chart tables; this checks invocation, not the tables
independently or every multibyte and combining sequence.
Separate cases check duplicate sets across slots, superfluous locks, a
truncated multibyte graphic and restoration after a stored definition.
The packaged inventory also checks all 81 ordered transitions between the
nine supported supplementary control sets after NSR. The 72 distinct-set
cases round-trip; the nine self-transitions must fail in both public APIs.
Span tests distinguish a picture opcode from a character at the same byte,
including after a lock, and check that NSR restores IR 136.
The same package fixture checks all 169 primary-control transitions:
156 distinct-set round trips and 13 redundant designations rejected.
The unit suite tries every following octet for eight set/shift pairings,
distinguishes BS from cursor-back, and processes 4,096 changes away from
and back into the IR 135 reset without recursive re-entry.
The archive consumer crosses all 13 primary and nine supplementary control
sets with the five definition commands. At both an explicit END and a chained
definition, it checks whether the primary set was restored or retained. The
standalone tests also try all six raw definition delimiters under a foreign C1.
In a separate matrix, each of the 132 graphic-registration witnesses supplies
the operand for IR 133 repeat, all three photo definitions and all five IR 136
definitions, before and after reset. Removing the last operand byte must
fail for repeat and, for all 19 multibyte sets, within each definition even
when its terminator is present. These are public-API checks of known cells,
not an independent decoder or proof of the complete presentation grammar.
For registered marks the package consumer compares post-reset acceptance to
ordinary GeneralString for 13 marks × 53 letter/SPACE bases × two editions
(IR 142 and 156). Each pair is checked in GR, in GL with SI, as the operand
of a forward repeat, and in a photo definition. Both public inputs must
reject an invalid pair; successful reads and constructions must write the
original bytes. Separate package tests apply their base-indexed IR 38/53
tables and ANSEL span expectations after reset as well. This checks that the
new path preserves the reviewed repertoire; it does not qualify new marks.
IR 134 APA has negative fixtures for both proposed address
widths and the alternative coding-system prefix. These tests enforce the
context-free API boundary; they do not establish device emulation.
IR 36/140 and T.101 single shifts are checked with every operand in four
lower-register states; G0/G1 cannot supply a missing G2/G3 operand.
The packaged tests distinguish T.101 cursor-back from BACKSPACE beside
national punctuation, in both orders. IR 74 CEX is tested bare and with
every single following octet under ASCII, Katakana and Kanji selections;
these negative tests do not establish support for JIS control strings.
The GeneralString C1 tests check all 256 candidate bytes at first
use of IR 73, redundant selection, and that a new value starts without it.
For seven additional C1 registrations, packaged tests enumerate first-use
octets under all five tags and subsequent C1 octets. Bibliographic spans are
tested with every single body and end byte in initial IR 6. Additional
sweeps cover IR 13 and both IR 109 invocation areas, including vacant cells.
The package-external consumer checks Japanese, accented and shifted graphics
through construction, decoding and byte-exact writing. IR 67 and its separately designated
revision IR 124 do not inherit each other's control state.
For IR 142, packaged tests exercise all 13 accent prefixes against both
cases of every basic Latin letter under IR 2 and IR 6, plus SPACE, for all
five string tags. The underline tests check all 96 supplementary positions
in both invocation areas and reject incomplete or interrupted graphics. The
external fixture round-trips an underlined accent and a supplementary symbol
in right-hand invocation, and a left-hand underline and accent followed by a shift to its base.
For IR 158 the package exercises the spacing acute and high ogonek in both
invocation areas. For IR 167 it tests all eight vocalization marks individually
and all 64 ordered pairs, including tag restrictions and unassigned neighbors.
A separate public-API sweep matched all 192 G1 positions against the two
registered charts, using Python's ISO-8859-6 decoder as a second reference
for the shared Arabic ranges C1–DA and E0–FA. This checks byte assignments,
not Arabic rendering or a Unicode mapping for the Sámi signs.
For IR 105, the package-external consumer checks the lower-register form of
each of the 132 positive graphic examples and rejects both single shifts
after each through the decoder and value constructor. The packaged unit test
also checks all 256 candidate operand bytes for both shifts in six states,
and verifies that another C1 registration can still use those same octets.
For IR 77, the packaged tests check every final byte after 14 parameter
spellings across all five string tags, both on designation and later in the
same value. They also check incomplete sequences, preservation of the active
graphic set and a 300-digit count. The external package fixtures switch from
IR 73 to IR 77 and round-trip cursor movement, tabulation and absolute
positioning, including a column with leading zeroes.
The IR 77 editing and scrolling cases distinguish decimal counts from the
four erase selectors (each tested with 00000–00255). They check the SPACE
intermediate for horizontal scroll and the following graphic in a non-ASCII
chart. The packaged fixture round-trips mixed commands and rejects selector 03.
For IR 77 page and position controls the tests distinguish single counts,
single coordinates and coordinate pairs. Archive fixtures round-trip a
page count, a position with an omitted field and a report with leading
zeroes, and reject an explicitly zero second coordinate.
The installed tests also sweep each of twelve new selective commands with
values 0–255 both alone and inside a list. They cover required versus
defaultable numeric fields, 300-digit fields and repeats, rejection of
private/reserved values, exact graphic boundaries, and use under the wrong
tag. The external reader/writer has exact-byte fixtures for the remaining
19 names. For the four erase functions, the tests place each selector
from 0–255 at the beginning, middle and end of a list; the external fixture
preserves empty/default fields. Area and cancel controls likewise round-trip
without changing their surrounding text. No device action, lookup or output
expansion is performed.
For IR 67 and IR 124, the packaged tests enumerate all 256 possible single
suffix bytes after a sorting join or cyclic permutation marker. They also
check complete versus truncated multibyte and accented operands, use on
the first designation and later, and explicit versus end-of-value closure.
The external read/write fixtures preserve the original order and length.
All four IR 77 command-string introducers are checked against each possible
body byte, alone and between valid bytes. Tests distinguish ST from BEL and
an escaped terminator, require a clean character boundary, and resume the
prior graphic chart after ST. The package consumer round-trips the four
forms and rejects an invalid interior byte and a missing terminator.
For T.101 IR 133, packaged tests exercise all 65,536 count/graphic byte
pairs for forward repeat and all operand bytes for four display controls:
size, colour, flash and conceal. The photo-macro tests sweep selectors,
names and single body bytes, and reject truncation even after 4,096 chained
definitions. The package consumer preserves colour, flash and chained macro
bytes and rejects incomplete definitions. Forward-repeat tests also enumerate each operand byte with
Katakana G0 and Latin-3 G1 in each invocation area; fixtures include an
accent with its base and a two-byte cell, not just IR 6. Separate IR 136
tests cover name, byte and terminator
boundaries and non-IR-6 contexts. Both repeat commands are tested against
all 256 preceding byte values in primary, supplementary, mosaic-left and
mosaic-right configurations. A count or coordinate cannot supply a spacing
byte. Glyph and texture tests distinguish named introductions from glyph
continuations, including an unterminated chain and 4,096 consecutive
continuations. The external fixture checks exact bytes and rejects malformed
counts, missing names and repeats under an unrelated graphic set.
All eight T.101 definition kinds have external checks for commands inside
their bodies, before and after reset, through all five string tags. The
standalone tests enumerate every selector/count byte in the three photo
introductions, and every count in the five pre-reset IR 136 introductions.
The registration inventory separately checks 154 witnesses against five
tag-specific expectations (770 cases), plus IR 105 and IR 108 controls.
For registered graphic changes **inside** definition bodies, the external
suite exercises 132 registrations × eight definition forms × two entry
states: 2,112 complete changes and 2,112 truncated controls. It requires
exact reproduction or rejection at both public entry points. Other tests
contrast the old and new repertoires byte by byte inside and after a
definition, and distinguish graphic changes from an RPC operand or a
picture opcode. None of these tests execute a macro.
For controls the packaged consumer crosses 13 primary sets with nine
supplementary sets, eight definition kinds, two initial states and two
endings: 3,744 combinations. Each is read and written, then followed by a
second designation that distinguishes retained from discarded state.
Controls cover all four two-byte IR 133 collection delimiters and all six
single-byte IR 136 delimiters under a foreign C1. Long-chain, wrong-set
END, missing operand, unfinished area, and nested-definition cases are
checked separately.
For IR 135 reset inside a definition the packaged consumer checks all
eight forms, explicit and chained closes, both interrupted address slots,
and which chart interprets the bytes after the close. The standalone
suite compares 8,960 picture items (32 opcodes × eight width settings ×
seven operand lengths × five IR 136 forms) with the top-level reset
decoder. This is a consistency check, not an independent picture oracle.
Separate expected-byte examples distinguish stored and presented picture
widths after a nested photo reset and reject picture opcodes in photo text.
For IR 234 the package checks that the seven direction characters leave the
selected graphics unchanged, cannot finish an accent, and do not hide an
unassigned byte. External fixtures cover right-hand invocation in GraphicString
and ObjectDescriptor and left-hand invocation in GeneralString, including an
unmatched pop and an unclosed embedding. No visual ordering is asserted.
For IR 107, the packaged tests exercise all 5,120 digit/spacing/final
combinations per route (initial TeletexString and explicitly designated
GeneralString), plus wrong-set rejection and switches in both directions.
Both routes test all 81 nondefault rendition-parameter pairs, all 100
two-digit page-format spellings, and a 64-pair graphic-size matrix.
Mixed-command fixtures round-trip through the packaged reader and writer.
IR 72, 89 and 128 tests check every graphic cell both immediately
after designation and after another graphic in that set. IR 128 tests also
cover its 13 accent positions against both Latin letter cases and all 16
marks followed by SPACE. Separate G1 tests cover every initial and replacement
set pair for all 43 G1 registrations under all five tags, including missing
or redundant shifts and the independence of the two graphic areas. A second
43 × 43 matrix tests replacement of a saved G1 after restoring G0. The suite
also checks all 256 designation finals and distinguishes unsupported marks
from unassigned cells when invoked on either side. For a
replacement G0, all 256 candidate bytes are checked for single-byte Katakana
and for the second byte of the IR 87 hiragana row under all five tags. For the
ten Latin sets, all 960 occupied/unassigned decisions were also compared
with Python’s corresponding ISO-8859 codecs, independently of DER framing.
For Arabic IR 127, Hebrew IR 138/198, Thai IR 166 and Greek IR 227, all
480 positions were checked against those codecs and the registration charts;
the original Hebrew edition excludes the two later direction marks. IR 150
tests distinguish the Greek sigma sending form from its receive alias and check
the Greek acute/diaeresis combinations against T.61 Figure E-2. The IR 156
matrix checks all 13 accent positions against 52 Latin letters and SPACE,
including the three spacing accents that require their single-byte IR 6 forms.
The Japanese matrix checks all 94 × 94 positions in each of IR 87 and IR 168
under all five tags, including both edition-specific additions. The same
grid check covers the 1978 edition (IR 42) and the separate IR 159 supplement,
which only three of the five tags admit. For JIS X 0213, the packaged tests
check each of 26,508 positions in IR 228, 229 and 233 at first use and after
another pair, under all five tags. The two plane-one masks differ at exactly
the ten positions in IR 233 attachment B. The Chinese
IR 165 matrix checks every position both immediately after designation and
later in the string. It distinguishes 8,388 converter-mapped positions from
55 additional positions shown on the registration charts. Tests for Chinese
IR 58 and Korean IR 149 enumerate each 94 × 94 grid across all five tags.
A separate comparison of the public constructor with Python's codecs found
only the two later Korean allocations absent from IR 149. This is
not full ISO 2022 coverage. For the seven registered CNS planes, the packaged
tests exercise all 61,852 positions under each tag at first use and after a
graphic. The historical charts, not EUC-TW conversion, determine acceptance.
The same checks cover the 17,672 positions of Blissymbol IR 169 and Korean
IR 202. For IR 169, tests distinguish unsupported indicators from unassigned
cells. For IR 202, the registered chart takes precedence over a later
conversion table at row 12, cell 65.
No native evidence from
v0.34.2 is carried forward for the new writers.

## DER basic values (v0.34.2, internally tagged)

The [new packaged tests](../release-notes/RELEASE_NOTES_0.34.2.md) check
literal encodings for eight public primitive types and compare all two-byte
INTEGER, ENUMERATED and OID contents against separate acceptance rules.
The new bounded proof covers two-byte inputs; it is not a general DER proof.

## Transactional DER framing writer (v0.34.1, internally tagged)

The [writer fixture](../assurance/der-foundation/consumer/src/writer.rs) checks
literal wire headers, shared resource ceilings and unchanged output on errors.
It compares every two-byte constructed payload against a complete reader walk.
This tests framing, not the validity of opaque primitive values or a schema.

## DER ownership baseline (v0.34.0, internally tagged)

The [packaged tests](../release-notes/RELEASE_NOTES_0.34.0.md) replay the
same 23 framing and typed-value tests through both the standalone DER reader
and PKI. Both import paths share the same types on Linux x86-64 and compile
on Cortex-M with Rust 1.90.0 and 1.100.1. This is not writer or full DER coverage.

## Complete-formula foundation (v0.33.2, internally tagged)

The [packaged toy models](../release-notes/RELEASE_NOTES_0.33.2.md) compare
34,984 short-Weierstrass addition cases and 9,120 Montgomery differential
steps with separate affine group calculations. The latter require a known,
finite, nonzero difference coordinate. Neither result qualifies a production
curve, a full scalar ladder, or secret inputs.

## Prime-field operations (v0.33.1, internally tagged)

The public-input inversion and conditional-negation tests pass for both the
workspace and the unpacked field crate on Rust 1.90.0 and 1.100.1. Inversion
is compared with a Python integer oracle, including rejection of zero.
Square-root vectors cover the even-root convention, zero, full-width squares
and nonsquares. These are functional tests, not proofs of inversion or square
roots, or a timing qualification.

The public subgroup scalar has a separate modulus. Its 512-bit reduction
is compared with Python integer remainder for 44 inputs. The final six-harness
Kani replay verified exact 32-byte scalar import and the single-bit recurrence
alongside the four field foundation properties. The [recorded source digest](../assurance/prime-field/kani-source.sha256)
binds this replay; it is not a solver proof of the complete reduction loop.

Batch inversion is checked against 28 nonzero Python inverse encodings in a
single call. Separate tests check all-or-nothing rejection, workspace length
and clearing behavior, and guard cleanup during unwind. These are functional
checks rather than a proof of batch inversion.

The [v0.33.1 platform observations](../assurance/prime-field/v0.33.1-platforms.tsv)
record the field, scalar and cleanup test binaries actually executed on the
two compiler endpoints. Cross-builds without execution are not listed.

## Prime-field foundation (v0.33.0, internally tagged)

The [Fp25519 fixture](../crates/brynja-math-prime-field/tests/field.rs)
checks strict decoding and arithmetic against Python integer answers. The
[proof and package record](../release-notes/RELEASE_NOTES_0.33.0.md#what-the-arithmetic-proofs-cover)
distinguishes full-width import, sum and difference proofs from the vector
tests and the narrower one-byte accumulation proof. The external archive
consumer ran on Rust 1.90.0 and 1.100.0. The [platform record](../assurance/prime-field/v0.33.0-platforms.tsv)
identifies the optimized binaries that ran on each OS and architecture.
These checks do not establish target timing, curve correctness or private-key safety.

## Fixed-limb exponentiation (v0.32.2, internally tagged)

The [public exponentiation tests](../crates/brynja-math-fixed/tests/exponent.rs)
compare all three widths against an independent binary-exponentiation oracle
and check unchanged outputs on context mismatch. These are public-data tests,
not evidence for using private exponents. The [packaged consumer](../assurance/fixed-limb/consumer/src/lib.rs)
also exercises the two unpacked crate archives on both Rust endpoints
and compiles for Cortex-M. The separate RSA component predicate checks
public bit length, parity and range only.

The [secret-exponent regression tests](../crates/brynja-math-fixed/tests/secret_power.rs)
exercise that separate opt-in path using public known answers, bad widths,
foreign contexts and clearing guards. The method is absent in the default
archive consumer. All three width suites ran on Linux x86-64/ARM64/RV64,
Apple Silicon and Windows x64 (KVM) with both compilers. The [linked
review and replay instructions](../release-notes/RELEASE_NOTES_0.32.2.md#native-execution-and-linked-table-selection)
cover the four table scans. The [operation index](../assurance/fixed-limb/v0.32.2-operation.tsv)
also identifies exponent traversal, limb multiply, Montgomery reduction,
result transfer and temporary clearing for each tested width and build.
These are linked-code observations, not whole-operation timing qualification.

## Fixed-limb multiplication and reduction (v0.32.1, internally tagged)

The [arithmetic record](../release-notes/RELEASE_NOTES_0.32.1.md) separates
production-width differential checks from the limb and final-subtraction proofs.

## Fixed-limb integers (v0.32.0, internally tagged)

The [full-width tests and limb proof](../release-notes/RELEASE_NOTES_0.32.0.md)
cover fixed-width arithmetic, not RSA or target-specific timing.

## RFC 8439 packaged consumer (v0.31.3, internally tagged)

The [public API acceptance fixture](../release-notes/RELEASE_NOTES_0.31.3.md)
checks the portable chain, standalone native primitives and paired AEAD on
Linux x86-64, Linux ARM64, Apple Silicon and Windows x64 MSVC at both Rust
endpoints from staged archives. Each target executed its own binaries,
including the Windows 11 guest. A separate native RV64 Linux replay covered
the standalone Poly1305 owner, including refusal with vector access disabled;
there is no paired RV64 AEAD. These checks do not qualify timing.
The platform-specific observations below
belong to the previous tag, not a fresh multi-platform run.

## Opt-in Windows x64 MSVC Poly1305 and ChaCha20-Poly1305 (v0.31.2, internally tagged)

The [Windows tests and measurements](../release-notes/RELEASE_NOTES_0.31.2.md#windows-x64-msvc-extension)
ran release binaries inside Windows 11 on an x86-64 KVM guest. Both supported
Rust endpoints passed the MAC and paired AEAD checks with AVX2 available;
with AVX2 hidden, the identical paired binaries refused both native owners.
Portable operation remains available. Long records benefited on this CPU;
short MAC updates could be slower. This is not a timing-security qualification.

## Opt-in RV64 Linux Poly1305 (v0.31.2, internally tagged)

The [standalone RVV arithmetic probe](../release-notes/RELEASE_NOTES_0.31.2.md#rv64-linux-standalone-poly1305-admission-experiment)
passed correctness checks under QEMU and on a SpacemiT X60. On that CPU it
beat the portable reference at all three required long-message sizes on both
compiler endpoints. The subsequent [streaming-owner comparison](../release-notes/RELEASE_NOTES_0.31.2.md#integrated-rv64-linux-streaming-owner-experiment)
also passed on the X60 with key clearing included. Small fragmented updates
were slower than portable. The standalone leaf now offers the explicit
`poly1305-rvv` owner. These throughput observations apply to the measured
candidate, not every RV64 system. Ordinary Poly1305 and all RISC-V
ChaCha20-Poly1305 operations remain portable.

## Opt-in AArch64 Poly1305 and ChaCha20-Poly1305 (v0.31.2, internally tagged)

The [native paired results](../release-notes/RELEASE_NOTES_0.31.2.md#aarch64-paired-aead-campaign)
cover Neoverse-V2 Linux and Apple M2 Pro macOS, not all AArch64 targets.
Both compiler endpoints passed RFC and differential seal/open, both buffer
layouts and interruption tests. Throughput does not qualify constant-time behavior.

## Opt-in Linux x86-64 Poly1305 (v0.31.2, internally tagged)

The [paired AEAD campaign](../release-notes/RELEASE_NOTES_0.31.2.md#linux-x86-64-paired-aead)
separately covers Linux x86-64 SSE2/AVX2 seal/open, rejection before decryption,
nonce consumption and output staging. It is not evidence for another CPU family.

The [25-weight AVX2 results](../release-notes/RELEASE_NOTES_0.31.2.md#integrated-25-weight-comparison)
cover the standalone owner on two named compilers, not AEAD or other targets.
Native known answers, streaming, tag rejection, key cleanup and ISA-masked
controls passed. Short updates can be slower than portable. No independent
review or target-wide constant-time qualification is claimed.

## Portable ChaCha20-Poly1305 (v0.31.1, internally tagged)

Both compiler endpoints passed the RFC vectors and 813 independently
generated AEAD records. The [scope and reproduction instructions](assurance/chacha20poly1305-portable.md)
separate the interruption tests and three Kani harnesses from target-specific
comparison and erasure claims.

## Standalone Poly1305 (v0.31.0, internally tagged)

Five field proofs passed. The Linux x86-64 verifier compared all 16 bytes and
cleared the borrowed key on both Rust endpoints. The
[assurance record](assurance/poly1305-portable.md) identifies the exact builds,
scope of Miri and sanitizer testing, and the stack-copy limitation. No timing
qualification, independent verification or AEAD support is implied.

## Standalone AES-GCM and GMAC (v0.30.5, internally tagged)

On Linux x86-64 the [installed consumer](../scripts/aes-gcm/check-installed-consumer.py)
passed for all three import routes, both families and both compiler endpoints
(Rust 1.90.0 and 1.100.0), with portable and explicitly required AES-NI/PCLMUL
owners. The latter also passed the linked-code screen. The same three routes
passed the portable Go differential campaign and the required x86-64 paired
Go/NIST archive replay for all three AES widths. On both compilers the Linux
AArch64 pair passed its unit and public vector tests under QEMU; Linux ARM,
macOS ARM and Windows MSVC also compiled. These are not fresh native Windows
or ARM observations, or a new timing qualification.

## Standalone GHASH (v0.30.4, internally tagged)

The portable [archive consumer](../scripts/ghash/check-packaged-api.py) passed on
Rust 1.90.0 and 1.100.0 through the standalone, composition and façade routes.
It checks NIST intermediates, split updates, ownership and bare-metal Cortex-M
compilation. On Linux x86-64, the three archive routes also passed native
PCLMUL, masked-feature fallback/rejection and bad-startup-answer quarantine
controls on both compilers. Eight installed AES-GCM/GMAC consumers passed the
linked AES-NI/PCLMUL screen (30 message bodies per binary). Earlier hardware
timing observations belong to their recorded
builds; this extraction does not resolve the Arm timing control.

## Standalone AES (v0.30.3)

On Rust 1.90.0 and 1.100.0, the [archive consumer](../assurance/aes-leaf-identity/lib.rs)
exchanged all three widths of key owners across the standalone, composition and
façade imports, checked known ciphertexts, and compiled for bare-metal Cortex-M.
Feature isolation, provider short-write quarantine and rejection of an unavailable
required backend were tested separately. Eight installed x86-64 AES-GCM/GMAC
consumers passed their linked AES-NI/PCLMUL screens (30 message bodies each).
These are compatibility and correctness checks, not new timing or physical
fault-resistance qualifications.

Older AES disassembly screens name symbols under the pre-extraction
`brynja_crypto` crate. Use their recorded revision to reproduce those
observations. They are not evidence for a newly linked `brynja_cipher_aes`
artifact; extending a target-specific claim requires reviewing that artifact.

## ChaCha20 installed public API (v0.30.2)

The [installed campaign](../assurance/chacha20-consumer/README.md) passed all
eight route/compiler combinations. NEON execution here is under QEMU, not
native ARM qualification. The scalar, SSE2 and NEON implementations are unchanged.

## ChaCha20 acceleration (v0.30.1 development)

The x86-64 SSE2 and little-endian AArch64 NEON owners are explicit opt-ins.
The [four-block comparisons](../assurance/chacha20-parallel/README.md) separate
native Ryzen and Apple M2 Pro throughput from Linux QEMU correctness.
The RV64 V research candidate passed correctness but lost to scalar on the
native X60; it is not in a production crate. None of these measurements
qualifies timing or side-channel resistance.

## Portable ChaCha20 (v0.30.0 development)

The [scalar acceptance record](assurance/chacha20-development.md) separates
RFC examples, independent differential testing, and a proof of counter bounds.
It does not qualify timing on any target or authenticate messages.

## AES-GCM and GMAC downstream acceptance (v0.29.4)

The [installed-consumer checks](../assurance/aead-installed-consumer/README.md)
passed on both compiler endpoints for portable and required Linux x86-64
execution. They verify installed downstream binaries with locally packaged
library dependencies, not registry publication. The release notes distinguish
[fresh runs from retained platform evidence](../release-notes/RELEASE_NOTES_0.29.4.md).

## Accelerated AES-GCM and GMAC (v0.29.3 development)

`brynja-verify run aes_gcm x86-pair-development` exercises the private
framing and opt-in public AES-NI/PCLMUL owners on a suitable Linux x86-64
host. `brynja-verify run aes_gcm x86-packaged-pair` passed the Go and NIST
functional replays and a bounded screen of the AES, GHASH and tag-comparison
paths in the same eight linked executables on both compiler endpoints.
Ordinary constructors remain portable. See the
[integration checklist](assurance/aead-accelerated-development.md) for the
admission contract, stage-by-stage x86 error/unwind coverage, and the
limits of the linked-code check. Both compiler endpoints completed the scoped
x86 timing screen on one AMD host without an alarm; the retained records can
be replayed with `brynja-verify run aes_gcm x86-pair-timing-record`.
The paired operations also passed native route, lifecycle and packaged corpus
tests on Linux ARM64, Apple Silicon and Windows x86-64 (KVM guest) on both
compiler endpoints. `brynja-verify run aes_gcm native-pair-functional-records`
validates those retained records; it does not run new native or timing tests.

## Packaged portable AES-GCM and GMAC (v0.29.2)

`brynja-verify run gmac packaged-portable-acceptance` runs both Go
comparisons against unpacked crates through both public imports on Rust
1.90.0 and 1.100.0. The [fixture](../assurance/aead-portable-acceptance/README.md)
also tests tag-type separation and observable cleanup. It does not establish
timing properties or execute on Cortex-M.

## Portable GMAC (v0.29.1 development)

`brynja-verify gmac` reports the recorded results for public vectors and
cleanup, downstream API isolation, and all 6,750 applicable NIST AAD-only
cases. An independent Go comparison exercises 2,730 additional boundary messages.
Both Rust endpoints exercised both direct and facade path dependencies;
the Cortex-M check was compile-only. The [GMAC checklist](assurance/gmac-development.md)
records how to replay them and what they do not establish.

## AES-GCM framing and portable composition (v0.29.0 development)

`brynja-verify run aes_gcm framing` exercises private length, counter and
authentication-framing logic only. See the [open implementation and
verification steps](assurance/aes-gcm-development.md).
`brynja-verify run aes_gcm portable-composition` separately exercises private
portable seal/open at all key widths with 128-bit tags.
`brynja-verify run aes_gcm owner-policy` checks private fixed tag lengths,
nonce exhaustion and consumption on error or unwind, and unchanged in-place
buffers on rejection. `brynja-verify run aes_gcm public-consumer` exercises
both public path dependencies separately on the host and compiles them for
Cortex-M. `brynja-verify run aes_gcm packaged-public-api` replays all 18 NIST
worked examples and three independent general-IV fixtures through both
unpacked public package routes at both compiler endpoints. The owner check
also covers short IV overflow and the final invocation on error or unwind.
`brynja-verify run aes_gcm transaction-proof` checks the shared caller-output
commit for arbitrary bytes and lengths 0–17, in-place and disjoint: no write on
error and only the staged bytes on success. This does not prove authentication,
arbitrary-length behavior, cross-process nonce allocation or AArch64 timing.
`brynja-verify run aes_gcm nist-gcmvs` replays the six NIST response files
against the public direct API: 33,750 supported cases at each compiler endpoint;
13,500 unsupported short-tag cases excluded. See the [replay instructions](assurance/aes-gcm-development.md).
`brynja-verify run aes_gcm boundary-differential` compares both buffer
layouts to Go's AES-GCM across generated lengths, including empty and
partial blocks. All 66,150 operations matched on each Rust endpoint.

## GHASH public API usability (v0.28.3 internal tag)

The [runtime consumer](../assurance/ghash-runtime-consumer/README.md) reuses the
hash-checked portable NIST corpus from the archive. Both compiler endpoints
and both public crate routes exercise split updates, bounds and cleanup. The
52 configurations include negative controls; they are not 52 hardware runs.
Cortex-M evidence is compile-only. No timing or GCM claim follows.

## GHASH runtime selection (v0.28.2)

`brynja-verify run ghash packaged-x86-runtime` checks the default-off
`ghash-runtime-execution` interface through both public package entry points.
`Ghash::new` remains portable. Only the explicit constructor can choose
Linux x86_64 PCLMUL, Linux RV64 scalar Zbc or AArch64 Linux/macOS PMULL. See the [x86 review, controls and linked artifact
identities](assurance/ghash-acceleration.md#x86-production-route-review-v0282).
`brynja-verify run ghash packaged-rv64-runtime` exercises the [RV64 route](assurance/ghash-acceleration.md#rv64-public-scalar-route)
under QEMU, including Zbkc-only fallback. `brynja-verify run ghash packaged-pmull-runtime`
checks the Linux Arm public package route under QEMU; the [Arm admission record](assurance/ghash-acceleration.md#arm-public-pmull-route)
separates native functional tests from the open timing limitation. RISC-V vector
GHASH is not implemented. This is not a GCM or FIPS service.

## Portable GHASH package acceptance (v0.28.1)

Run `brynja-verify run ghash packaged-public-api` or
`python3 scripts/ghash/check-packaged-api.py`. Both build local Cargo
archives and check selected files against the source before compiling any
consumer. This is acceptance of the internal package set, not resolution
against crates.io's published versions. The runner verifies both the
dependency entry point and the absence of checkout fallbacks.

On Rust 1.90.0 and 1.100.0, both direct and facade consumers exercise the
15 published GHASH intermediates at every split, an independent multiblock
polynomial oracle, budget rejection without partial consumption, and live
caller-buffer clearing on success, error, cancellation and unwind.
Each route also compiles and runs the README example and checks 11 paired
positive/negative ownership programs. The package import must also fail
specifically at the GHASH import without the opt-in, with dependency defaults,
and with only the AES block opt-in. The archived NIST and lifecycle test
sources are pinned by digest so future backends cannot silently replace them.
The Cortex-M result is a compile check, not native execution. A separate
host compatibility run enables all features of the dependency; it is not
the forced-portable graph. In v0.28.1 there was one raw GHASH profile, no decrypt
direction, GCM tag, or selectable accelerated GHASH backend.

The [package review disposition](assurance/ghash-package-review.md) records the
exact test-count checks, validation before negative compiler probes, and
assembly review of all three cross targets on both compiler endpoints.
The [lifecycle](assurance/ghash-lifecycle.md) and
[code-generation and timing](assurance/ghash-portable-screen.md) scopes
remain distinct. This milestone changes no arithmetic or secret owner and
adds no formal proof, spill-erasure guarantee or timing qualification.

## Portable GHASH (v0.28.0 development)

The default-off `hazmat-ghash` interface operates on pre-framed blocks and returns a
secret intermediate, not a GCM tag. The portable field check covers all 15
distinct GHASH cases in the [NIST GCM worked examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
at every byte split, plus polynomial long-division comparisons. The examples
include AAD only, ciphertext only, both, neither, and separately padded inputs.
Tests supply the framing; GHASH itself does not add padding or encode lengths.
The [caller-storage lifecycle checks](assurance/ghash-lifecycle.md) cover
clearing of live caller buffers; the [x86-64 host screen](assurance/ghash-portable-screen.md)
records a separate, bounded timing and assembly observation. Compile-only screens
also check the inlined update body on Cortex-M, RV32 and Android AArch64 using
Rust 1.100.0. No native timing or spill erasure is inferred from those builds. Use
`brynja-verify ghash` for the current checkout's status. None of this admits a
hardware backend or qualifies other targets, all downstream builds or GCM.

## External-key provider API candidate (v0.27.6)

The [provider completion record](assurance/aes-provider-completion.md) covers
the optional AES-128/192/256 typed backend and key-owner contracts. AES-128
source compatibility is retained; permission, output, quarantine and destruction
mechanics are shared. No production AES arithmetic, CPU admission or dependency
changes are introduced, but the public provider API is extended.

Scoped checks before version preparation passed 48 lifecycle tests per run
under native/MSRV, ASan and Miri, 168 paired API probes per compiler endpoint,
no_std compilation and the provider doctest. Archive-only consumers passed
384 lifecycle test executions across eight configurations, plus four Cortex-M
compile checks. The expanded registry regression suite passed 1,085 tests.
Version changes do not relabel those earlier snapshots as current executions.

These tests use mocks, not a hardware module. Applications retain responsibility
for actual device key identity, width, permissions, mechanism and session policy.
There is no device client, native FFI, OpenBao integration or mandatory HSM.
Timing qualification remains unresolved, RISC-V remains evidence-only, and no
physical-fault or whole-program erasure claim is added.

Candidate commit, owner pentest/retest, the unchanged finite final gate and
exact-commit GitHub/CodeQL remain pending. No approval record or release tag is
created by this preparation; no crates.io publication is selected.

All 30 working-tree preflight checks passed on 2026-11-13, after correcting the
documentation-only AES source-review hash and rerunning the advisory check with
cache access. The package consumer was also refreshed on facade 0.27.6.
See the [candidate notes](../release-notes/RELEASE_NOTES_0.27.6.md) for the initial
failures and bounded reruns. This is not a commit-bound final-gate result.

The following sections retain historical milestone snapshots, not current
candidate approval.

## AES usability acceptance candidate (v0.27.5)

The [acceptance record](assurance/aes-usability-acceptance.md) and
[usage guide](aes-usage.md) cover portable and forced-accelerated public
composition, caller-buffer cleanup, exact width/ownership diagnostics and
no_std archive isolation. Both Rust endpoints passed the new scoped checks
before candidate version preparation. The final checklist is unchanged;
version/pin changes do not convert earlier snapshots into new executions.

No production arithmetic, dispatch, provider API or dependency changes are
introduced. On 2026-11-13 the owner explicitly carried the accelerated timing
deferral into this milestone: usability acceptance, not full timing
qualification. RISC-V remains evidence-only and unadmitted. No native
refresh, physical protection or universal erasure is claimed. Candidate final
checks and exact-commit GitHub/CodeQL remain pending; no scheduled pentest or
crates.io publication is selected under the internal-milestone policy.

All 30 checklist commands passed as working-tree preflight on 2026-11-13.
This is not a clean-commit gate result. The existing final gate's review guard
is unchanged; candidate commit and owner retest remain the current handoff
before commit-bound approval. See the acceptance record for the two corrected
preflight setup/metadata failures and retained earlier source snapshots.

Older sections below preserve their milestone snapshots, including historical
pending statements; they do not describe the current candidate's approval.

## RV64 scalar AES candidate (v0.27.4, in progress)

The [scoped review follow-up](assurance/aes-riscv-pentest-remediation.md)
preserves both owner-supplied reports, corrects the AES/Zkt premise and retains
the accepted fault/residue limitations. It adds a tested evidence-only report
query and a 72-mutant store-width regression, without changing AES instructions
or admission. Follow-up tests passed: 1,070 registry tests, 42 release-workflow
tests, both core QEMU campaigns and eight packaged linked consumers. These
engineering dispositions are not a new independent review or release approval.

The [development record](assurance/aes-riscv-development.md) describes the
evidence-only Zkne/Zknd AES-128/192/256 implementation and its QEMU runner.
Ordinary static and hosted routes remain unadmitted. The offered cloud host
does not report the required AES extensions; no native AES qualification is
claimed. QEMU functional checks do not establish timing or physical resistance.
The registered campaigns now include archive-only AESAVS for direct/facade
routes, caller-buffer boundary comparisons with portable AES, independent host
OpenSSL answers replayed under QEMU, and bare-metal RV64 no_std/API builds on
both compiler endpoints. A bounded final-linked ELF-byte review now covers the
six raw expansion/round bodies, their memory bounds and explicit scratch clears.
Exact templates also bind the volatile byte-clear loop and two retained
destruction bodies in every linked consumer, including their clearing targets.
Six block-session bodies also bind entry/postchecks, terminal quarantine,
direction and matched-width leaf calls, with the retained unwind edge bound
to the live resume import. Six key-owner constructors additionally bind admission,
exact storage lengths, matching expansion, scratch cleanup and ownership transfer.
The separate startup review binds the evidence-only admission boundary, all
three public schedules, six block answers and terminal health; its QEMU campaign
requires quarantine for each of 688 individually corrupted reference bytes per
consumer. Libc/loader behavior remains trusted, and startup self-tests are not
physical-fault protection for later operations.
Six public-encryption boundaries additionally bind staged publication after
postchecks, scratch cleanup and unchanged output on rejection for cached and
ephemeral owners, with matched leaf and named runtime-import targets.
Six secret-output bodies also bind destination admission clearing, both
directions, matched leaf/session calls, result gating, scratch/error cleanup
and successful clearing-owner transfer. These are bounded retained-body checks,
not qualification of arbitrary downstream callers or exception dispatch.
Candidate metadata, the normative/control mapping and misuse inventory are
reconciled for 0.27.4. After the version bump, both core QEMU checks (296 test
executions), all 32 bare-metal builds/248 paired API probes and eight packaged
linked consumers passed again. The 1,069 registry tests and 42 scoped-release
tests passed, alongside requirement, API-profile, release-plan, workspace,
SBOM, formatting and documentation checks. Broader earlier AVS, oracle and
startup-corruption runs retain their own source snapshots; they were not
relabelled or rerun as part of this metadata refresh. Owner pentest/retest,
the existing final gate and exact-commit green GitHub remain pending. This is
not release approval or native qualification.

## Accelerated AES-family candidate (v0.27.3)

Opt-in accelerated AES-128/192/256, clearing owners, supported hosted admission
and optional scoped DIT are implemented. The
[acceptance record](assurance/aes-acceleration-acceptance.md) retains exact
functional/compiler/native observation boundaries and the owner's decision to
defer inconclusive timing acceptance. No original alarm is discarded or changed
into a current pass. DIT is not whole-owner DMP mitigation, and the crate does
not configure privileged Intel DOITM state or claim physical-fault resistance.

The owner-supplied [focused retests](assurance/aes-acceleration-range-retest.md#owner-supplied-focused-retests-and-finalization)
confirm the lifecycle fixes with no new serious coding flaw. Physical/fault and
high-assurance platform restrictions remain explicitly unresolved. Candidate
versions, consumer pins and metadata are prepared for the existing finite final
gate and exact-commit GitHub checks; tag authorization remains separate.

The sections below are historical milestone snapshots, not live candidate
approval or a claim that their pending activities remain release blockers.

## Portable AES-family acceptance (v0.27.2 candidate, in progress)

The [acceptance record](assurance/aes-portable-acceptance.md) now covers
archive-only consumers, AESAVS Monte Carlo/multiblock campaigns, packaged
independent comparisons, bounded x86_64/AArch64 and final-linked code reviews,
native AWS observations and predeclared fixed-versus-random timing screens.
Production AES code is unchanged. The facade version is prepared as 0.27.2;
candidate-scoped package/API/compiler checks and both hosts' fixed/random
observations have been refreshed. Native artifacts match the candidate inputs
and passed the existing bounded review policies. Earlier observations remain
preserved under their original identities, not silently promoted to new passes.
Owner pentest and the existing finite final gate remain pending. This does not
promote physical side-channel/fault resistance, complete compiler-spill erasure
or arbitrary downstream builds to qualified status. Older sections below retain
their milestone-specific development scope; they are not the live v0.27.2 result.

## AES-192/256 development scope (v0.27.1 candidate)

Distinct ephemeral and cached portable key owners are implemented behind the
existing opt-in feature. Initial FIPS schedules, published block examples,
ownership and error/unwind checks are described in the
[wide-key development scope](assurance/aes-wide-development.md).
The full single-block KAT corpus, independent differential checks, bounded
production parameter/index proofs, seven-owner emitted Drop checks and separate
wide operation-scratch/explicit-clear dispatch checks are added. The isolated
public consumers now exercise all three widths across fourteen compilers and
four Cortex-M compile-only builds. Bounded LLVM dataflow and fingerprint-bound
assembly review cover all eleven portable helpers on the two x86_64 compiler
endpoints. The separate 26-campaign wide-key host timing screen recorded zero
alarms on its first run; exact population, timing boundaries and local evidence
identifiers are in the development scope. The normative requirement and
[control mapping](security-controls.md#aes-192256-development-contract-v0271)
now describe all three widths without promoting family qualification. Candidate
metadata and the finite checklist are prepared, and the registered AES refresh
passed. Owner review and the clean-candidate final gate remain pending, as do
the broader target/side-channel campaigns scheduled for v0.27.2.

## AES-128 development scope (v0.27.0, in progress)

`brynja-crypto::aes` provides a development-only portable AES-128 key owner and
forward/inverse block APIs, plus explicit failure-atomic public ciphertext.
They require the default-off `hazmat-aes-block` feature, including explicit
forwarding through `brynja`. No HSM is required. The
[pentest dispositions](assurance/aes128-pentest-remediation.md) retain unresolved
physical-threat and broader compiler-qualification limits separately from crate
fixes; remediation is awaiting the owner's retest, not release approval.
NIST AES-128 block KATs, an independent OpenSSL comparison, ownership,
round-boundary faults, exact misuse diagnostics, bounded field/index proofs,
compiling mutation controls, bounded public-owner emitted Drop dispatch and
operation-scratch/explicit-clear dispatch, isolated direct/façade consumers
across fourteen pinned compilers, a bounded synthetic host timing screen,
six-helper LLVM secret-dataflow and fingerprint-bound helper assembly review,
MSRV and selected dynamic checks are registered under
`brynja-verify aes`.
The source-bound register tracks AES-128 as a development-only variant owner;
the broader AES-family requirement remains planned. The
[control mapping](security-controls.md#aes-128-development-contract-v0270)
and threat model distinguish implemented block operations from future modes,
key generation, backends and qualification.
Registration alone is not a pass. The [development contract](assurance/aes128-development.md)
lists remaining milestone work and the compiler/target limits of those checks.
There is no whole-program constant-time,
independent review, full-AES-family, mode or deployment qualification claim.

## HKDF development scope (v0.26.0)

Modern SHA-2 HKDF/TLS labels in `brynja-crypto` and explicit legacy SHA-1 HKDF
in `brynja-legacy-hkdf` are implemented but qualification is unfinished.
The [owner-supplied scoped retest](../security/pentest/v0.26.0.md) through
`5ca34e14` reports no qualifying Critical/High/Medium findings. This records
development review, not named independent cryptographic verification,
military-production approval or completed cross-target qualification.
The [requirements and control mapping](security-controls.md#hkdf-development-contract-v0260)
separates vectors, ownership, debug/optimized lifecycle tests, public-bounds
proofs, bounded public-owner and operation-scratch clearing dispatch, source-level
side-channel and derivation-invariant reviews, scoped ASan/LSan and Miri cases,
bounded host timing diagnostics and compile-only target
observations. `brynja-verify hkdf` and
`brynja-verify legacy_hkdf` display current scoped results without executing
checks. They are not independent review, a full derivation proof, side-channel
qualification or release approval. Existing component evidence is not rerun
solely because this composition has been added.

## Existing component inventory

General SHA-512/t is a separate **Fully implemented** portable extension: v0.24.26 implements
ordinary/hardened byte/bit hashing and typed secret output under the
[authority/API contract](sha512-t-contract.md); final family closure is v0.24.29.
The [final scalar and ordinary CPU evidence](sha512-t-final-evidence.md), scoped
owner pentest and archived native observations close portable acceptance.
CPU candidates remain unadmitted; this does not grant independent verification.
The six named SHA-2 identities remain fully implemented and unverified.

The original admission-gated candidate interfaces below are distinct from the
new operational authorities. Static and hosted raw execution shipped in
v0.24.31/.32. The v0.24.33 [ordinary SHA-2 integration](sha2-ordinary-execution.md)
adds complete default-off hashing through those authorities for all six named
identities and all 510 general-t parameters. Its owner review and
[native functional observations](../assurance/sha2-execution-observations/v0.24.33/README.md)
passed; the v0.24.33 tag is signed. The separate v0.24.34
[hardened SHA-2 execution](sha2-hardened-execution.md) has its committed native
evidence and owner retest; its tag is signed. Default hardened
constructors remain portable; enabling
ordinary execution does not confer independent verification or FIPS validation.

This document preserves Brynja's crate-level assurance inventory. It answers
which internal package owns a security-sensitive scope; it does not claim
that every listed scope is implemented or that an internal boundary is a
consumer-usable cryptographic capability. The concrete, public capability
tables in the [project README](../README.md#cryptography-verification-status)
are the primary implementation-status summary.

No cryptographic or protocol component in this repository has been
independently reviewed. A component only moves from ❌ to ✅ when a named
independent reviewer signs off and linked evidence identifies the exact
reviewed implementation. Passing the project's own tests, CI, Kani, Miri,
sanitizers, fuzzing, differential testing, or pentests does not by itself
constitute independent cryptographic or protocol verification.

Repository-local acceptance hashes detect drift; they are not signatures or
independent review attestations. A contributor able to change both source and
its hash inventory can make them agree. Review of both changes remains necessary;
a signed commit or tag identifies its signing key, not independent approval.

FIPS validation is a separate official claim. Brynja has no FIPS 140-3
validation, certificate, validated module, approved security policy, or
certificate-bound operational-environment claim.

Default-off [ordinary SHA-3/SHAKE execution](sha3-ordinary-execution.md) is now
implemented separately from portable constructors. Its owner retest passed;
native Mac/AWS functional observations are archived and required local release checks passed. Portable algorithm completion
does not establish acceleration qualification.

Separate [hardened Keccak execution](hardened-keccak-execution.md) provides
default-off erasing SHA-3/SHAKE/cSHAKE owners and typed secret outputs. Its owner
retest, committed native Intel/Linux Arm/Apple Arm observations and required
local release checks passed. Default constructors stay portable. This does not
establish independent verification, register/spill erasure or FIPS validation.

Separate [hardened legacy SHA-1 execution](legacy-sha1-hardened-execution.md)
is implemented with default-off static and hosted authority, seven erased owned
regions and typed secret outputs. Owner-accepted retest and reviewed AMD, Intel,
AWS Arm and Apple M2 Pro correctness captures cover the current source closure.
The v0.24.42 release checks passed and its tag is signed. SHA-1 stays collision-broken legacy
compatibility; this evidence is not independent verification, timing/migration
proof, physical-copy erasure or FIPS validation.

Separate [ordinary MD5 batch SIMD execution](legacy-md5-execution.md) exposes
default-off AVX2/NEON authority and hosted selection for bounded public-data
batches with actual-work reports. The signed v0.24.44 release also implements distinct
[hardened MD5 SIMD owners](legacy-md5-hardened-execution.md) with source-owned
cleanup and typed secret outputs. Its owner-supplied retest and all four native
lanes for both ordinary and hardened execution passed, as did final release
checks. Portable defaults and old candidate admission are
unchanged. Neither path is independently cryptographically verified or FIPS
validated, and hardened ownership does not repair MD5's collision weakness.

The signed v0.24.45 milestone adds separate, default-off [SHA-224/256 multibuffer
SIMD](sha256-batch-execution.md) for public data only. AVX2 processes eight
independent messages and NEON four; owner retest, fresh native qualification
and release checks passed. This does not change the verification status of portable SHA-2
or authorize secret-bearing SIMD use.

The signed v0.24.46 milestone adds [SHA-512-family multibuffer SIMD](sha512-batch-execution.md):
four AVX2 lanes or two NEON lanes, including distinct per-lane general SHA-512/t
IVs and canonical bit outputs. The supplied retest is accepted, including explicit
owner acceptance of the ordinary public-only, non-erasing limitation; fresh
[native evidence](sha512-batch-native-evidence.md) passed. All 538 detached checks
and GitHub checks passed; the tag records the owner-accepted ITU download outage
exception. Ordinary scratch is not erased; independent verification is unchanged.
The v0.24.47 Keccak multibuffer implementation and owner-supplied retest are
complete. Fresh four-platform [native observations](keccak-batch-native-evidence.md)
passed with explicit performance limitations. All 372 detached commands, final
tag-gate checks and GitHub passed; signed v0.24.47 points to `002ae1ba`.
Earlier single-state evidence was not substituted for this multibuffer collection.
The signed v0.24.48 [hardened batch owner work](hardened-multibuffer-owners.md)
includes clearing scheduled, streaming and bounded threaded ParallelHash owners,
exact complete-input proofs and completed-only clearing result transport. Its
release checks and GitHub passed. The v0.24.49 [dedicated x86 SHA-512 kernel](x86-sha512-execution.md)
has development SDE, cleanup, mutation and emulated sanitizer evidence; native
instruction qualification is absent and exceptional pentest remains pending.
Independent verification remains unchanged.

### Workspace component inventory

The table covers the [workspace directory](../README.md#workspace). A planned
boundary reserves an API location, not an implemented protocol. Independent
verification is separate from functional and packaging results.

| Component | Cryptographic or protocol scope | Independent review or official validation status |
| --- | --- | --- |
| `brynja` | Modern façade with explicitly selected codec and cryptographic features; no working TLS client or server | ❌ Not independently verified |
| `brynja-hash-core` | Shared fixed-output hash interfaces | ❌ Not independently verified |
| `brynja-core` | Constant-time operations plus provider, CPU-backend, entropy, secure-random, clock, pending-operation, FIPS-aware state, and mandatory security-outcome contracts | ❌ Not verified |
| `brynja-hash-sha2` | All six fully implemented FIPS 180-4 ordinary and hardened byte-oriented and canonical arbitrary-bit SHA-2 algorithms with forced optional ordinary CPU candidate APIs, compiler-resistant cleanup evidence, and combined package-external acceptance | ❌ Not verified |
| `brynja-hash-sha3` | All six fully implemented FIPS 202 ordinary/hardened byte and arbitrary-bit functions plus complete SP 800-185 encodings and cSHAKE128/cSHAKE256 ordinary/hardened byte and arbitrary-bit APIs; hardened owners classify public versus typed-secret output | ❌ Not verified |
| `brynja-mac-kmac` | Complete KMAC128/KMAC256 and KMACXOF128/KMACXOF256 with strength-only default APIs, feature-gated exact conformance, hardened in-place source clearing, typed output, and constant-time tag verification | ❌ Not independently verified |
| `brynja-hash-tuple` | Complete TupleHash128/TupleHash256 and TupleHashXOF128/TupleHashXOF256 with structural whole or exact-length streamed items, arbitrary-bit inputs and outputs, and ordinary or hardened ownership | ❌ Not independently verified |
| `brynja-hash-parallel` | Complete ParallelHash128/ParallelHash256 and ParallelHashXOF128/ParallelHashXOF256 with allocation-free sequential streaming, arbitrary-bit input/output, hardened ownership, and ordered caller-scheduled leaves | ❌ Not independently verified |
| `brynja-hash-parallel-std` | Optional zero-dependency worker/leaf-budgeted native-thread executor with one fail-closed operation at a time per executor, reusable worker-sized storage, and fallible scoped launch over the portable leaf-job and ordered-collector API | ❌ Not independently verified; excluded from FIPS boundaries |
| `brynja-mac-hmac` | Modern HMAC over SHA-2 and SHA-3 | ❌ Not independently verified |
| `brynja-mac-poly1305` | One-time Poly1305 authenticator with explicit portable and accelerated owners | ❌ Not independently verified |
| `brynja-cipher-chacha` | Raw IETF ChaCha20 stream cipher; no authentication | ❌ Not independently verified |
| `brynja-aead-chacha20poly1305` | Detached RFC 8439 ChaCha20-Poly1305 sealing and opening | ❌ Not independently verified |
| `brynja-cipher-aes` | Raw AES-128/192/256 blocks and external-key adapter contracts | ❌ Not independently verified |
| `brynja-universal-hash-ghash` | GHASH on pre-framed blocks, not a standalone MAC | ❌ Not independently verified |
| `brynja-aead-gcm` | AES-GCM detached sealing and opening, plus GMAC authentication | ❌ Not independently verified |
| Future `brynja-mac-*` | Other reusable MACs | ❌ Not implemented or verified |
| `brynja-crypto` | Composition and provider contracts, hash and MAC re-exports, cipher and AEAD routes, generic HKDF-SHA-2/SHA-3 and SHA-2-only TLS labels; no RSA or ECC | ❌ Not verified |
| `brynja-crypto-cpu` | Explicit hash, AES, GHASH, ChaCha20 and Poly1305 kernels with target-specific admission. Dedicated x86 SHA-512 has emulated development evidence only; RISC-V Keccak remains scalar-only | ❌ Not independently verified; dedicated x86 SHA-512 native qualification absent |
| `brynja-crypto-cpu-std` | Hosted CPU detection and explicit execution, protected and resident profiles. RISC-V auto-detection disabled; no blanket acceleration qualification | ❌ Not independently verified |
| `brynja-encoding-asn1` | Shared identifiers, primitive checks, character repertoires and time syntax; not an ASN.1 compiler | ❌ Not independently verified |
| `brynja-encoding-asn1-schema` | Standalone type model and bounded linker; no codec dispatch or source compiler | ❌ Not independently verified |
| `brynja-encoding-der` | Strict DER reader, typed and schema-aware writer and opt-in guarded output | ❌ Not independently verified |
| `brynja-encoding-ber` | Bounded BER framing, typed codecs, schema support, public streams and opt-in guarded binary output | ❌ Not independently verified |
| `brynja-encoding-cer` | Canonical CER reading and writing, public streams and opt-in guarded binary output | ❌ Not independently verified |
| `brynja-math-fixed` | Unpublished fixed-width arithmetic and modular exponentiation, not an RSA implementation | ❌ Not independently verified |
| `brynja-math-prime-field` | Unpublished arithmetic on public field elements and scalars, not a key exchange | ❌ Not independently verified |
| `brynja-platform` | Planned platform adapters; boundary only | ❌ Not independently verified |
| `brynja-pki` | Compatibility DER and primitive readers. X.509 validation, path building and revocation are not implemented | ❌ Not verified |
| `brynja-protocol` | Shared TLS and DTLS record-envelope parsing and encoding | ❌ Not verified |
| `brynja-tls` | Planned modern TLS routing; boundary only | ❌ Not verified |
| `brynja-tls12` | Planned TLS 1.2 engine; boundary only | ❌ Not verified |
| `brynja-tls13` / `brynja-tls13-handshake` | Planned TLS 1.3 record and handshake engines; boundaries only | ❌ Not verified |
| `brynja-quic-tls` | Planned QUIC/TLS handshake integration; boundary only | ❌ Not verified |
| `brynja-dtls` | Planned DTLS engines; boundary only | ❌ Not verified |
| Future `brynja-openpgp-core` / `brynja-openpgp-armor` / `brynja-openpgp` | RFC 9580 packet, armor, certificate, key, signature, encryption, compression, and message processing | ❌ Not implemented or verified |
| Future `brynja-openpgp-legacy` | Explicitly isolated deprecated OpenPGP read, decrypt, or verify compatibility | ❌ Not implemented or verified |
| `brynja-legacy-hmac` | Explicit legacy HMAC over MD5 or SHA-1 | ❌ Not independently verified |
| `brynja-legacy-hmac-std` | Opt-in hosted legacy HMAC owners | ❌ Not independently verified |
| `brynja-legacy-hkdf` | Explicit historical HKDF-SHA-1 compatibility | ❌ Not independently verified |
| `brynja-legacy-sha1` | Portable ordinary/hardened byte/bit SHA-1; collision-broken legacy compatibility | ❌ Not verified |
| `brynja-legacy-md5-std` | Default-off ordinary and hardened hosted MD5 batch SIMD; separate protected compiled sessions | ❌ Not independently verified |
| `brynja-legacy-sha1-std` | Opt-in hosted ordinary and hardened SHA-1, protected and Apple Silicon resident session profiles | ❌ Not independently verified |
| `brynja-legacy-md5` | Portable ordinary/hardened byte/bit MD5; collision-broken legacy compatibility | ❌ Not verified |
| `brynja-sanitization` | Fixed-size secret ownership and explicit Brynja-region copies | ❌ Not verified |
| `brynja-strict` | Strict-only protected modern sessions; no ordinary, raw or legacy exports; fail-closed resource admission | ❌ Not independently verified; qualification pending |
| `brynja-legacy` / `brynja-legacy-tls10` / `brynja-legacy-tls11` | Unpublished legacy façade and TLS 1.0/1.1 boundaries, not protocol engines | ❌ Not independently verified |
| `brynja-legacy-ssl2` / `brynja-legacy-ssl3` / `brynja-legacy-wtls` | Unpublished SSL and WTLS boundaries | ❌ Not independently verified |
| `brynja-legacy-pct` / `brynja-legacy-snp` | Unpublished PCT and SNP boundaries | ❌ Not independently verified |
| `brynja-interop` / `brynja-proofs` / `brynja-test-support` / `brynja-xtask` | Repository-only interoperability, proof, test and maintenance packages | ❌ Not independently verified |
| `brynja-research-ssl1` | Unpublished SSL 1.0 research boundary, not a production protocol | ❌ Not verified |
| Future `brynja-fips-module` / `brynja-fips` | FIPS 140-3 cryptographic module and policy boundary | ❌ Not FIPS validated |

### Historical portable hash acceptance

The portable hash milestones covered all six portable FIPS 180-4
SHA-2 byte-oriented and canonical arbitrary-bit algorithms with separately packaged downstream acceptance;
all six portable FIPS 202 SHA-3 and SHAKE ordinary byte and arbitrary-bit functions over one
private Keccak-f[1600] owner with separately packaged downstream acceptance;
all four SP 800-185 encodings and complete ordinary/hardened cSHAKE128 and
cSHAKE256 with package-external and independent-oracle acceptance; all four
KMAC/KMACXOF identities with hardened ownership and typed verification;
all four TupleHash/TupleHashXOF identities with structural whole or streamed
items, arbitrary-bit input/output, hardened in-place ownership, and borrowing
incremental readers;
all four ParallelHash/ParallelHashXOF identities with exact `B` and leaf-count
encoding, allocation-free sequential streaming, arbitrary-bit final leaves,
hardened output, indexed caller scheduling, ordered collection, and a separate
bounded `std` executor;
one frozen package-external portable acceptance contract across all fourteen
SP 800-185 identities, their official outputs, ordinary and hardened profiles,
streaming, arbitrary-bit, zero-length, exact-item, scheduled-leaf, real-data,
Rust-version, and declared bare-metal paths;
the shared alert/failure,
bounded numeric/resource, borrowed-read, transactional caller-buffer write,
workspace/arena, secret-lifetime, zeroization, fixed-width constant-time,
provider, entropy/secure-random, typed-clock, and pending-operation foundations;
the shared TLS/DTLS record-envelope boundary; bounded DER framing and admitted
canonical ASN.1 values; and the separately selected sanitization adapter.

The SHA-2 and FIPS 202 ordinary and hardened byte/arbitrary-bit APIs are usable,
and the combined v0.24.11 cross-family acceptance has passed. Both expanded
families are therefore **Fully implemented**. These results do not qualify any
accelerated route. Later milestones added the primitives and schema-driven
codecs listed above; see the [current feature guide](facade-features.md).
No X.509 validator or complete protocol engine is provided. Independent-review status cannot be
inferred from implementation, testing, formal proof, pentest, or release
status. The derived SP 800-185 family is **Fully implemented** after v0.24.17
replayed the frozen portable contract, completed the required local release
checks and reviewed same-commit AMD, Intel, AWS ARM and Apple M2 observations.
All backend and parallel execution routes have passing or explicit unadmitted
dispositions. No CPU backend admission, independent verification or FIPS
validation follows from this acceptance.

## Legacy final public acceptance

SHA-1 and MD5 completed their ordinary/hardened byte/bit, streaming/one-shot,
batch where applicable, and host fallback/rejection acceptance at v0.24.23.
See [the final evidence boundary](legacy-hash-final-acceptance.md) and its
[machine-readable claims](../assurance/legacy-hash-final/claims.toml). All four
CPU candidates remain unadmitted. Collision resistance, independent review,
FIPS validation and secret-bearing acceleration are not claimed.
