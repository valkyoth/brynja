# v0.34.3 registered-string worklist

Start at `python3 scripts/pki/der_progress.py`. The [progress gate](../../assurance/der-foundation/README.md#resuming-v0343)
tracks individual subitems, not just the family headings below.

All 22 primitive tags in this milestone have packaged read/write examples.
The [registration inventory](../../assurance/der-foundation/consumer/src/registered-sets.md)
accounts for all 155 entries, **not** all legal byte sequences. The list
below tracks the known gaps by wire rule rather than asking for one push per
registration. Each row is open, including rows with partial implementations.
The [release notes](../../release-notes/RELEASE_NOTES_0.34.3.md) identify
the source sheets, current accepted forms and tag restrictions.

### A. Character combinations

| Batch | What remains to decide or implement |
| --- | --- |
| A1. Backspace and overstrikes | IR 2/25/121/122: distinguish a spacing punctuation mark from its diacritic use in either order with BACKSPACE. Check the active C0 meaning and prefer a directly assigned character where required. Do not extend BACKSPACE to graphic-only tags. |
| A2. Bibliographic combining marks | IR 31/55 Greek accents and numeric primes; IR 38/53 Latin marks and split ligatures; IR 231 ANSEL combining marks. Establish base, ordering and multi-character rules from each registration, not from a generic Unicode combining-class test. |
| A3. Other script-specific marks | IR 59, 158 and 167 closed at the encoded-repertoire level. Only IR 180 remains: 16 of 60 toned uppercase vowels have direct cells; the other 44 need the VN2 composite spelling. Obtain the actual ESC sequence or a verifiable implementation before admitting it. |
| A4. Blissymbol indicators | IR 169: match its 19 indicator positions to permitted base symbols and exclude combinations already directly encoded. The multibyte occupancy test establishes neither. |
| A5. Overlays and spacing alternatives | Separate listed characters from optional display effects in IR 70/90/99/128/142/156 and T.61. Record each reviewed restriction as a sending rule, a profile limit or an implementation gap; do not broaden acceptance simply to make every assigned byte pass. |

A2 progress: IR 55 accepts a bounded sequence of up to three adjacent marks
before a letter of the same chart. The [release notes](../../release-notes/RELEASE_NOTES_0.34.3.md)
list the supported orders and bases. IR 31 and IR 55 now also accept the
reviewed adjacent numeral-letter/sign pairs, including each chart's distinct
order for thousands. IR 31's eight capital breathing marks have adjacent
base tests and packaged fixtures. For the 21–2F over-letter marks, the
next evidence needed is a transmission-order rule or an independent
IR 31 encoding example; the later IR 55 rule is not interchangeable.
Other numeric spellings and multi-mark orders outside the reviewed subset
remain open.

IR 231 now covers single modifiers and both paired two-letter marks on
IR 6 letters and reviewed ANSEL letter cells. For stacked marks the
reviewed subset is one above-letter mark (60–6A, 6D–6F or 7E) followed
by one below-letter mark (70–79). Either or both halves of a spanning
mark may likewise precede one below-letter mark on its own base. A separate
set of 74 spellings has two marks above an IR 6 letter. Other same-side
combinations and longer stacks remain open.

IR 38 and IR 53 now have packaged witnesses for both spanning signs:
one common left half, a letter, a right half from the originating chart,
and a second letter. IR 53 additionally supports 320 single-accent spellings
on companion letters (including caron, horn and comma below) and
seven above/below pairs plus the 74 two-above spellings listed in the
release notes. IR 38 admits 301 spellings with one of 17 nonspacing
accents on a German IR 21 letter. The two charts differ even at assigned
positions (e.g. 49 and 57). Other base/mark pairs and stacks remain open;
IR 38 note 5 establishes nonspacing behavior but not an order between
multiple marks on one letter.

### B. Controls, designation and invocation

| Batch | What remains to decide or implement |
| --- | --- |
| B1. Primary control sets (C0) | Compare all 13 implemented charts with their control definitions. IR 7/26 newspaper formatting, justification, font selectors and delimited graphic instruction text are covered. Super-shift and device-specific instruction contents are not. Check transport-only controls, operand-bearing shifts, and ESC-first use against canonical register availability. |
| B2. Supplementary control sets (C1) and direction | Review remaining functions in IR 40/56/67/73/77/107/124/133/136, including the permitted contents of bibliographic spans and command parameters. See the IR 77 inventory below. The separate IR 234 directionality subitem is complete: the three broad tags round-trip its assigned graphics without running a layout algorithm. IR 105 already has a documented non-applicability decision. |
| B3. Videotex coding system | All 32 picture opcodes, slot assignments, NSR, escaped C1 and alternate right locks have wire tests. Local macro calls now use the actual invocation context (below). Nested, externally supplied and repeated calls requiring a rescan remain outside this subset. Device-specific EDCs are not interpreted. This coding system is outside the 155-set count. |
| B4. Cross-set and tag boundaries | Recheck switches, saved state and pending characters across G0/G1 and C0/C1 for the five string tags. TeletexString and VideotexString have finite registration lists; a positive GeneralString example cannot establish support in either one. |

B3 progress: [X3.110 §§5.5 and 6.2.2–4](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub121.pdf#page=117)
distinguish stored references from presentation and transmission. All 96
names can be selected in G1–G3. A local call in a segment, glyph or texture
can validate a DEF that needs different invocation registers or DOMAIN.
One additional body scan per definition and reuse of the last matching
transition keep work linear. See the [limits](../../release-notes/RELEASE_NOTES_0.34.3.md#local-ir-108-calls).
No effect is assumed for an unknown name. B3 is not closed.

All 51 CSI function names in [ECMA-48:1979 §4.3, Tables 2–3](https://ecma-international.org/wp-content/uploads/ECMA-48_2nd_edition_august_1979.pdf#page=17)
now have packaged witnesses or grammar tests. This closes the name inventory,
not every operand: REP after controls, non-default device/font identifiers,
and other edition-specific default spellings are not
qualified. Outside CSI, STS/MW, CCH after a complete graphic and nonempty
selected/protected graphic areas have packaged witnesses. This does not cover
arbitrary area contents or standalone private uses. DCS, OSC, PM and APC
now have exact-byte and rejection fixtures for the 1983 registration's
command-string grammar; their application-defined meanings are not decoded. See the
[operand profiles](../../release-notes/RELEASE_NOTES_0.34.3.md#ir-77-csi-operand-profiles).

B2/B4: all 19 explicitly paired forms across IR 40/67/77/124 now use the
active graphic decoder, including graphic-set changes and shifts. The
[area profile](../../release-notes/RELEASE_NOTES_0.34.3.md#bibliographic-and-ir-77-area-spans)
now also covers IR 67/124 CUS between complete graphic operands and the
cyclic filing form without PSE when the suffix runs to the end of the DER
value. Nested controls and implicit internal catalogue boundaries remain
outside this profile.

B2/B4: the [T.101 supplementary profiles](../../release-notes/RELEASE_NOTES_0.34.3.md#t101-supplementary-control-operands)
now distinguish forward repeat in IR 133 from backward repeat in IR 136.
The package tests cover parameter ranges, adjacent graphic state, switching
between the sets, explicit and chained termination, and tag restrictions. Still open:
IR 133 photo-macro bodies requiring a foreign nested definition, a reset
that changes the decoding system, or invocation-time context; also repeat forms beyond a directly invoked cell
or a single immediately completed prefix. IR 133 now covers multibyte G0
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
new slot clears the repeat predecessor. Repeats of downloaded characters and general
presentation-code bodies remain outside this subset.

B1/B4 progress: ESC-first graphic and C1 designations are now checked for
all 13 C0 sets, including revision prefixes, redundant changes and invalid
operands. The archive consumer pairs each C0 change with the inventory's
explicit graphic and C1 witnesses. This does not resolve the remaining
transport or operand-bearing controls.

B4: the packaged consumer checks the witnesses for 154 registrations under
all five tags, using the service-specific initial registers and the separate
TeletexString and VideotexString lists. This closes the per-registration
tag matrix, not every transition or character within a registration.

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
reviewed rule, live calls, context-dependent stored payloads and
additional invocation spellings in this suffix remain open.
IR 134 APA still requires a display format (2 or 4 coordinate bytes).
The same four bytes can be either one address or an address and two letters;
inferring the width from remaining input is not a solution. Neither
remaining limitation has an approved deferral. Before an IR 135 reset, the IR 36/140 and T.101
G2/G3 single shifts have no canonical operand under the existing
[lower-register analysis](../../assurance/der-foundation/consumer/src/registered-sets.md#why-ir-105-has-no-positive-generalstring-example);
after that reset, SS2/SS3 can invoke their designated supplementary/mosaic cells.
IR 74 CEX (1C hex) is not a standalone control. The registration's last
sheet delegates its grammar to JIS C 6225:1979 (later JIS X 0207:1979).
The command table and operand rules are still needed before admission.
The packaged tests distinguish this rejection from an IR 1 separator,
including after a switch to Japanese graphics. No CEX deferral is approved.

A1 progress: the three T.101 C0 sets assign APB (cursor movement) at
08 hex. Only a decoded BACKSPACE can start or finish a national overstrike.
The paired codec preserves spacing punctuation beside APB and now handles
the [reviewed single-accent pairs](../../release-notes/RELEASE_NOTES_0.34.3.md#registered-graphic-strings)
in both BS orders across IR 2/25/121/122. It excludes available single-byte
spellings. Other bases, stacked marks and switches between BS and its
operand remain outside this subset; A1 is not closed.

### Stop condition

For each row, record the rule and edition, affected tags, and either (a) a
packaged exact-byte read/write example plus negative boundary tests, (b) a
source-backed reason the form is not applicable to canonical DER, or (c) an
explicitly approved deferral with a named destination and an accurate public
scope statement. A guarded rejection, a framing-only oracle or a green CI run
does not close a repertoire gap. No new deferrals are approved by this list.

Once every row has a disposition, freeze one candidate. Run the package and
platform matrix on both Rust endpoints, then the hostile-codec pentest and
normal release gate before tagging. Constructed schemas (v0.34.4) and full
DER acceptance (v0.34.6) are separate milestones.
