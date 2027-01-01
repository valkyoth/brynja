# v0.34.3 registered-string worklist

Start at `python3 scripts/pki/der_progress.py`. The [progress gate](../../assurance/der-foundation/README.md#resuming-v0343)
tracks individual subitems, not just the family headings below.

All 22 primitive tags in this milestone have packaged read/write examples.
The [registration inventory](../../assurance/der-foundation/consumer/src/registered-sets.md)
accounts for all 155 entries, **not** all legal byte sequences. The list
below tracks the known gaps by wire rule rather than asking for one push per
registration. The queue names open subitems; the tables retain the original questions.
The [release notes](../../release-notes/RELEASE_NOTES_0.34.3.md) identify
the source sheets, current accepted forms and tag restrictions.

### A. Character combinations

| Batch | What remains to decide or implement |
| --- | --- |
| A1. Backspace and overstrikes | Closed at the wire layer. See A1 below for the IR 25 exception and display boundary. |
| A2. Bibliographic combining marks | IR 31/55 Greek accents and numeric primes; IR 38/53 Latin marks and split ligatures; IR 231 ANSEL combining marks. Establish base, ordering and multi-character rules from each registration, not from a generic Unicode combining-class test. |
| A3. Other script-specific marks | IR 59, 158 and 167 closed at the encoded-repertoire level. IR 180 uses the registered G1 designation and VN2 base-then-tone rule for the 44 uppercase combinations without a dedicated cell. This is the X.690 registration profile, not a general VN2 file decoder. |
| A4. Blissymbol indicators | Closed for the documented base-first profile. IR 169 sheets 3.628–729 supply 2,267 annotation cells, checked with each of 19 indicators and all three broad tags. The source does not specify byte order for combinations. |
| A5. Overlays and spacing alternatives | Closed. IR 70/90/142 preserve the 1983 alternatives; IR 156 follows 1994. T.61 admits all thirteen separate marks, and its underline requires a complete graphic. IR 99/128 preserve the three Table 27 marks with SPACE only; §7.1 excludes the non-SPACE display effects from the repertoire. |

A2a closed at the encoded-cluster level: the [two Greek charts](../../release-notes/RELEASE_NOTES_0.34.3.md)
have distinct order, base, numeral and accent tests. IR 31's entry
identifies ISO 5428 as its source; the Pike decoder independently confirms
direction for the fifteen over-letter cells. This checks encoded forms,
not Greek spelling, numeric evaluation or typesetting.

A2b/c closed for the three Latin bibliographic charts. The byte parser
tracks direction, origin, required half and letter across designations.
IR 53 and ANSEL upper marks precede lower marks; IR 38 note 5 does
not impose this order. Tests include all former composition witnesses,
both bases of spanning signs, chart-specific letters, same-side stacks,
truncation, and long inputs. There is no Unicode normalization gate.

### B. Controls, designation and invocation

| Batch | What remains to decide or implement |
| --- | --- |
| B1. Primary control sets (C0) | B1a closed: IR 1 data controls and the corresponding positions in IR 7, 26, 36, 74, 130 and 140 are preserved. Newspaper super-shift uses the unique other designation; IR 106 SS2/3 follow T.61 Annex A in the post-reset environment. IR 74 CEX and IR 134 APA have separate entries below. |
| B2. Supplementary control sets (C1) and direction | B2a–c closed below, including IR 133/136. See the IR 77 inventory below. The separate IR 234 directionality subitem is complete: the three broad tags round-trip its assigned graphics without running a layout algorithm. IR 105 already has a documented non-applicability decision. |
| B3. Videotex coding system | All 32 picture opcodes, slot assignments, NSR, escaped C1 and alternate right locks have wire tests. B3a closed for explicit, bounded calls (below). B3b closed below for wire operands and presentation syntax. EDC1–4 are reserved for later standardization. This coding system is outside the 155-set count. |
| B4. Cross-set and tag boundaries | B4a closed: exercised both designation orders, independent locks, pending characters, C1 code width and the separate five-tag admission lists. See the register matrix below. |

B3b closed: [X3.110 §§4.3–4.4, 5.3, 6.1 and 7](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf)
separate presentation syntax from projection, geometry and display.
The package checks 20,480 pairs of XY and XYZ commands, each transparent
control inside valid and incomplete items, and [invocation contexts](../../release-notes/RELEASE_NOTES_0.34.3.md#naplps-slot-assignments)
including the explicit presentation option. Outer switches are not
presentation commands. GeneralString post-reset pictures share operand
lengths but not the NAPLPS transport or presentation grammar.

B3a closed: [X3.110 §§5.5, 6.1.6.3 and 6.2.2–4](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=117)
and [ECMA-35 §15.4.2](https://ecma-international.org/publications-and-standards/standards/ecma-35/)
distinguish stored references, live calls and the outer state. Names are
local unless supplied explicitly; session retention within a value also
requires explicit selection. The packaged tests cover all 96 levels,
12,288 small call graphs, cumulative budgets and immutable exact writes.
See the [work and context limits](../../release-notes/RELEASE_NOTES_0.34.3.md#local-ir-108-calls).
No display or data transmission is part of the codec.

B2b closed: all 58 ISO 6429:1983 CSI functions have packaged
parameter and reserved-slot tests, including private forms by explicit
agreement only. SS2/3 require assigned registers. Selected and guarded
areas can intersect. REP and CCH require completed graphics, not commands.
IR 73 uses explicit row bounds and the parallel commands, not serial-only
escape forms. T.61 lists have no inferred cardinality limit. See the
[operand profiles](../../release-notes/RELEASE_NOTES_0.34.3.md#ir-77-csi-operand-profiles).

B2a closed: [area rules](../../release-notes/RELEASE_NOTES_0.34.3.md#bibliographic-and-ir-77-area-spans)
track separate nonempty attributes, the DIN item exclusion, filing joins,
partial-line controls and cyclic suffixes with no implicit inner catalogue
boundary. IR 40 SS2/3 require the actual post-reset sets. IR 56's 31
display attributes do not select a new ISO 2022 chart; its CSI shares the
ISO 6429 parser with IR 77 (B2b).

B2c closed: [T.101 supplementary profiles](../../release-notes/RELEASE_NOTES_0.34.3.md#t101-supplementary-control-operands)
separate IR 133 forward repeat from IR 136 backward repeat. The two
definition sets can nest in either order. The unit test covers all 60
combinations of type, order and initial/reset register state. A same-set
introducer chains; crossing a suspended owner's boundary is rejected.
EDC1–4 are reserved despite the receiver's no-op rule (IR 136 sheet
4.107; T.101 §D.8.2.1(2)).
IR 133 now covers multibyte G0
and both G1 invocation areas. Its colour and flash selectors follow T.101
Annex B; photo definitions can be empty, explicitly ended or chained and
admit the reviewed standalone controls, selectors and forward repeat.
All eight definition forms now accept registered graphic designations and
the shifts available in the active primary set. A stored or transmit body
validates graphic changes locally; a presented body retains them at both
END and a chained introduction. The package checks designation or invocation
*inside* each form for all 132 graphic registrations, before and after reset.
This closes the directly usable registered-graphic transition cases, not
arbitrary shifts amid an unfinished mark.

The control-set switch matrix is also complete for the reviewed commands.
The packaged consumer pairs all 13 primary (C0) registrations with the nine
supplementary (C1) registrations that have canonical examples, in all eight
definition forms. It checks immediate use and which C0 survives each kind
of close. The defining C1 must be active again for its END or chained
introduction. In stored definitions the first raw delimiter must also be the
one the body parser sees. This does not qualify every command in each set.
IR 135 NSR can occur inside all eight definition forms, including when
the definition opened before the reset. Stored bodies restore their entry
state at END or a chain; live bodies retain the reset and subsequent changes.
An IR 133 photo body remains text, not a picture stream: it must switch
back to IR 133 for its delimiter. A reset does not admit a live macro
call or bytes whose meaning depends on an unknown invocation state.
The T.101 transparent-mode **envelope** is not an implicit escape in a DER
GeneralString. Annex B §§B.2.2 and B.2.4 put the DI/LI mode selector outside
the character code and give photographic data units separate framing.
Selecting IR 133 designates a C1 set, not that outer protocol. The package
tests distinguish literal ASCII `0` (30 hex) from an invented opaque-data
escape. No DER decoder for the T.101 transport envelope is required here.
IR 136 covers repeats of
SPACE, IR 6 primary text, IR 128 spacing graphics and IR 129 mosaics. Its
glyph and texture definitions accept directly invoked text, field attributes
and backward repeats, including in consecutive glyph slots. The start of a
new slot clears the repeat predecessor. Downloaded glyphs and macro calls
require a separately invoked set (T.101 §§B.3.7, D.5.5–6). Neither is
one of the registered GeneralString graphic sets; IR 135 reset does not
install them. The 96 DRCS slots are tested with repeat inside the
separate IR 108 VideotexString grammar, not via invented GeneralString
designators. Register use at call time in that grammar belongs to B3.

B1/B4 progress: ESC-first graphic and C1 designations are now checked for
all 13 C0 sets, including revision prefixes, redundant changes and invalid
operands. The archive consumer pairs each C0 change with the inventory's
explicit graphic and C1 witnesses. The paired codec checks operand-bearing shifts against the live
registers. NUL, EM, DLE and CAN are single characters in IR 1, not a way
to terminate, quote or remove bytes in this DER value. No transport
protocol, typesetter or device operation is performed.

B4a: the [package-external register matrix](../../assurance/der-foundation/consumer/src/registered_inventory/pairs.rs)
checks both designation orders and a dual-lock/restore sequence for
89 G0 × 43 G1 examples across five tags. It also distinguishes the
seven- and eight-bit columns for each supported C1. The checks use each
service's initial state and its own list, not just GeneralString.
[ECMA-35](https://ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf)
§§7.3, 8.3.3 (note 25) and 8.5.2 distinguish designation from invocation
and the two C1 representations. G1 in both areas is permitted, though
not recommended. A replacement changes both; LS0 restores only GL.
Shipped tests exercise the 96 positions of every G1, replacing a shared
chart, restoring a stored definition, retaining a presented one, reset,
and marks crossing a lock. After NSR an IR 142 underline can change
ranges to reach an accent on the same chart, but not change charts or
lose a pending base. The matrix checks transitions, not every possible
sequence of inputs.

B1 progress: the packaged inventory exercises all three T.101 C0 sets.
The [IR 132 registration](https://itscj.ipsj.or.jp/ir/132.pdf), sheets
4.85–88 (SHA-256 `2aef31f1aba9864953f016d61a82fbdb2cae189a973d07094bb80740e5010619`),
assigns 16 of 32 control positions. All 32 now have external tests at first
use and later, both before and after the IR 135 reset. This closes the
IR 132 position inventory; NUL and KMC from the later T.101 table are
not assigned in this registration.
IR 132 APS/NSR and IR 135 APS validate fixed-width coordinates. IR 134
repeat is covered, including its graphic predecessor and count.
IR 135 NSR now consumes the address or resumes at an interrupting control
and parses the suffix using [T.101 (1994), Annex D](https://www.itu.int/rec/T-REC-T.101-199411-I/en),
§§D.4.3 and D.6.1.6.5 (part 3 PDF SHA-256
`335be37da6279d45011a9425a35517a1f77043607ab51f1fa57c495e4fdd55a2`).
For eight-bit input, GL becomes primary G0 and GR becomes pictorial G1,
not the previously invoked chart; G2/G3 become supplementary/mosaic.
Package tests cover primary text, direct controls, both single shifts,
SI/SO and the five standard ESC locking shifts of Table D.2. All 32
two-dimensional picture opcodes have a wire witness in GR, GL and with
both halves active. The tests distinguish selective DOMAIN reset from NSR,
which also restores the register locks. Under the restored IR 136 C1 set,
all five definition commands now accept bodies made up of supported items.
DEF/DEFT discard local changes at END or the next definition; DEFP, glyphs
and textures retain changes. IR 136 sheets 4.104–106 govern names, masks and
repeat counts here, not the high-bit aliases of the IR 108 alternative
system. Explicit graphic changes now use the ordinary GeneralString G0/G1
charts, require immediate use, and reject a set already present in any slot.
The inventory replays one complete graphic per registration after NSR,
including multibyte pairs. The nine C1 sets with inventory witnesses
can now be selected inside or outside definitions, including the IR 124 revision.
IR 135 NSR restores IR 136 even after a C1 change. Post-reset IR 133 forward
repeat and nonempty photo bodies use the actual invoked graphic registers,
not the initial IR 6 assignment. After NSR all 13 C0 sets have explicit-change witnesses.
The selected C0 determines whether a control is a separator, positioning
command, locking shift or single shift; a change alone leaves the graphic
and C1 registers intact. DEF/DEFT restore C0; the other three definitions retain it.
A stored body is rejected if its C1 changes would reinterpret a raw definition
delimiter (80–85 hex). Registered marks can now complete in the live graphic
sets, including IR 142/156 letter and spacing forms, IR 38/53 companion
designations and both halves of an ANSEL spanning mark. A prefix cannot
cross an arbitrary control to find its base. A shift or designation in a photo
body must introduce a graphic, not a picture opcode. Forward repeat does
not accept multi-mark clusters. Other repertoire combinations without a
reviewed rule are not inferred. The B4a matrix above covers cross-register composition.
B1c closed for [IR 134 APA](../../release-notes/RELEASE_NOTES_0.34.3.md#registered-graphic-strings):
`GeneralStringProfile::for_ir134` supplies explicit dimensions. Both
fields use 6 or 12 bits; the decoder cannot infer widths from the
remaining input. Ordinary GeneralString still rejects APA without a
profile. The private row and external data syntax are not normal addresses.

Before an IR 135 reset, the IR 36/140 and T.101
G2/G3 single shifts have no canonical operand under the existing
[lower-register analysis](../../assurance/der-foundation/consumer/src/registered-sets.md#why-ir-105-has-no-positive-generalstring-example);
after that reset, SS2/SS3 can invoke their designated supplementary/mosaic cells.

### B1b — Japanese control extension

**Closed in the v0.36.0 checkout.** The owner-approved v0.34.6 deferral
ended with the printed JSA copy of JIS C 6225:1979 (JIS X 0207:1979).
Pages 1–18 contain the normative text; the commentary begins on page 19.
The [shared parser](../../crates/brynja-encoding-asn1/src/iso2022/jis.rs)
and [following-data checks](../../crates/brynja-encoding-asn1/src/iso2022/controls/jis.rs)
apply only to the explicitly selected GeneralString agreement. No scans
are distributed.

- §4, Table 2 (pp. 4–5) and §5.3, Tables 3 and 4 (p. 6): CEX is
  `1C` in IR 74. There are 20 parameterized identifiers (`21–34` hex)
  and 32 without decimal parameters (`40–5F`). Reject holes, private-use
  identifiers and truncated lists. An identifier is not a graphic cell.
- §5.4 (pp. 6–7) and Annex 2 (pp. 11–18): digits occupy the low nibble,
  in columns 2 (continue), 6 (last digit before another parameter) and
  7 (last digit of the final parameter). Respect leading zeroes, arity,
  mandatory prefixes and enumerations. Quantities never drive allocation,
  recursion, repetition or an unchecked offset.
- §2(15,18,31–35), Annex 1 (6–7) and Annex 2 (64–65,69–72,83,85–87):
  require complete directly invoked graphics, a nonempty delimited command,
  and exact byte spans. Track SCCC external identifiers, SCP pattern sizes
  and RBS per value. The device agreement starts with two-byte graphic
  identifiers and no assumed grid. External number representations use
  graphic positions `21–7E` (whole pairs for two-byte codes); the codec
  does not resolve them. A CPT address may use a vacant JIS X 0201/0208
  cell without admitting that cell as ordinary text. Count column-3 pattern
  bytes per line or across the entire packed grid, in the chosen scan
  direction. Never render, interpret a command or expand RCH.
- The [shared sweep](../../crates/brynja-encoding-asn1/tests/contents.rs)
  and [DER regressions](../../crates/brynja-encoding-der/src/asn1/basic/registered/tests/jis.rs)
  check all 256 identifiers, decimal boundaries, mode lifetime, stored
  definitions and malformed data. The [package consumer](../../assurance/cer-foundation/acceptance/src/joint.rs)
  checks exact bytes in all three syntaxes, including a split SCP list.
  This is wire validation, not terminal conformance or independent review.

The narrower **JAPAN/MARC** agreement retains its original sources:

- [ISO-IR 74, p. 7](https://itscj.ipsj.or.jp/ir/074.pdf#page=7) assigns
  1C hex to CEX and refers to JIS for syntax. The [control-picture proposal](https://www.columbia.edu/kermit//ftp/ucsterminal/control.txt)
  describes a display symbol, not a second encoding or a table of commands.
- The [National Diet Library format, note *2](https://dl.ndl.go.jp/view/download/digidepo_1001883_po_1.pdf?contentNo=1#page=3)
  and its [pre-2011 conversion guide, §1](https://warp.da.ndl.go.jp/20140715/20140701143520/http://www.ndl.go.jp/jp/library/data/pdf/2010madeno_data_mojicode_henkan.pdf)
  identify the two-byte mode as JIS X 0208:1990, with JIS X 0207 controls.
  PDF SHA-256 respectively:
  `2ef35c67dc2c2ef711b4bcf92fc46730c08a2481888aa8ad07ca308d8d5416bc`,
  `e81f13a651ecfc780d2be5fb3219f30fc86adf71b2a6a3381bbefe13ca3129f8`.
- [jmarcfilter](https://masao.jpn.org/software/jmarcfilter/),
  2002-03-18, recognizes 1C 4E through 1C 53 in `jmarcfilter.c` and
  `jmarc.pl`. These are two implementations in **one** project, not two
  independent standards. [C archive](https://masao.jpn.org/software/archive/jmarc-C.20020318.tar.gz)
  SHA-256 `b530de1eb80c1dab3820851bf54c995ff6890f4ee4da570e0a4579fcf7396e44`;
  [Perl archive](https://masao.jpn.org/software/archive/jmarc-Perl.20020318.tar.gz)
  SHA-256 `02a33f141d71f62bfc352ef3d8054477d5bbd0772f9146ea877743124c507386`.
  [SuikaWiki entries 19–20](https://wiki.suikawiki.org/n/CEX#anchor-19)
  helped locate this convention and a handbook excerpt, not the complete tables.

The [external fixture](../../assurance/der-foundation/consumer/src/japan_marc.rs)
checks all 256 selector bytes, the 1990-only suffix, wrong tags, limits,
unmodified short outputs and exact DER. Unlike a display filter, the
codec preserves the controls. It does not interpret their effects.
`GeneralStringProfile::STANDARD.with_japan_marc_cex()` requires C0 IR 74
and IR 168 live in GL. Ordinary GeneralString still rejects CEX. IR 1
retains its own separator. The full JIS agreement does not require IR 168.

A1: the three T.101 C0 sets assign APB (cursor movement) at
08 hex. Only a decoded BACKSPACE can start or finish a national overstrike.
The paired codec preserves spacing punctuation beside APB and now handles
the [registered overstrike rules](../../release-notes/RELEASE_NOTES_0.34.3.md#registered-graphic-strings)
in both BS orders across IR 2/25/121/122. The tests cover all 52 Latin
letters, stacked graphics, switches, incomplete operands and IR 25 note 2.
What a terminal displays at a shared position is not part of DER.

### Stop condition

For each row, record the rule and edition, affected tags, and either (a) a
packaged exact-byte read/write example plus negative boundary tests, (b) a
source-backed reason the form is not applicable to canonical DER, or (c) an
explicitly approved deferral with a named destination and an accurate public
scope statement. A guarded rejection, a framing-only oracle or a green CI run
does not close a repertoire gap. B1b no longer requires a carry-forward.

Once every row has a disposition, freeze one candidate. Run the package and
platform matrix on both Rust endpoints, then the hostile-codec pentest and
normal release gate before tagging. Constructed schemas (v0.34.4) and full
DER acceptance (v0.34.6) are separate milestones.
