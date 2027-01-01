# DER encoding reference

[Back to the crate overview](README.md) · [Reader guarantees](#what-the-reader-guarantees)

- [Integers and object identifiers](#integers-and-object-identifiers)
- [Text and display safety](#text-and-display-safety)
- [UTC and generalized time](#utc-and-generalized-time)
- [Registered strings and Videotex graphics](#registered-strings-and-videotex-graphics)
- [Videotex macros and agreements](#videotex-macros-and-agreements)
- [Primary controls](#primary-controls)
- [Japanese CEX commands](#japanese-cex-commands)
- [Display dimensions and resets](#display-dimensions-and-resets)
- [Supplementary controls](#supplementary-controls)
- [Bibliographic and terminal controls](#bibliographic-and-terminal-controls)
- [Registered graphic repertoires](#registered-graphic-repertoires)
- [Calendar and clock types](#calendar-and-clock-types)
- [Duration and TIME](#duration-and-time)
- [REAL](#real)
- [OID-IRI](#oid-iri)
- [Schema fields and work limits](#schema-fields-and-work-limits)
- [Reader limits](#reader-limits)
- [Writing one frame](#writing-one-frame)

## Integers and object identifiers

Use `BasicType::decode_exact` when you expect one of the listed primitive types and
want trailing input rejected. To encode, start from canonical contents with
`BasicType::from_contents`, then call `plan` and `write_exact`. The output is
unchanged on error. For a signed INTEGER with redundant sign extension, call
`BasicValue::normalize_integer` explicitly; wire decoding never normalizes.
That constructor interprets `[0x80]` as −128. For an unsigned modulus,
serial or signature component, use `BasicValue::unsigned_integer` with
public caller workspace: the same input produces contents `00 80` (+128).
The octet ceiling must cover both the input and any required sign octet.
This constructor does not check a protocol's permitted integer range.
OID contents are sequences of minimal base-128 groups, not dotted text.
Unlike the original `ObjectIdentifier::arcs()` interface, this byte-oriented
API does not require each group to fit in a machine integer.
If the next layer needs numeric `u64` arcs, admit the framed element with
`ObjectIdentifier::decode` at that boundary, including the packed first
group. Do not treat byte-oriented acceptance as success for the numeric API
or retry a rejected OID under a different profile.

## Text and display safety

**Validation is not display sanitization.** Text may contain controls, line
breaks and invisible characters. Escape untrusted text for the destination
before logging or displaying it. Never send raw contents to a terminal.

For text, select `BasicType::CharacterString(CharacterStringKind::…)`:
the constructor takes contents octets in that repertoire, not text to
transcode. For example, “€” is `20 AC` in BMPString, not its UTF-8 bytes.
The standalone UTF8String, BMPString and UniversalString codecs use the
ISO 10646:2003 assignments (Unicode 4.0) referenced by X.680, including private use.
They do **not** accept every modern Rust `char`: U+1D11E is in that
edition, U+1F600 is not. A leading U+FEFF is preserved as data, never
stripped or used to select endianness. Neither these types nor IA5String
can switch repertoires by escape. The older `CharacterString::decode`
checks scalar encoding and widths, not this additional edition boundary.

## UTC and generalized time

`BasicType::UtcTime` and `BasicType::GeneralizedTime` take canonical UTC
contents with seconds and a final `Z`. UTCTime limits seconds to 00–59.
Standalone GeneralizedTime also admits 23:59:60 at a UTC month end and
fractions with no trailing zero. This checks a possible spelling, **not**
whether a leap second was inserted. The compatibility readers
`GeneralizedTime::decode` and `CanonicalValue::decode_primitive` retain
their 00–59 limit. Validate with the profile that will consume the value.
Invalid input is rejected, not normalized. No ISO 2022 repertoire is inferred.

## Registered strings and Videotex graphics

For `BasicType::ObjectDescriptor`, pass descriptive text in the admitted
wire repertoire, such as `b"Signing key"`. It is **not** an OID or proof of
identity. ObjectDescriptor, GraphicString and GeneralString begin in ISO-IR
6; TeletexString and VideotexString begin in ISO-IR 102. VideotexString
cannot switch to IR 6 or IR 103. For Videotex Katakana, use the IR 13
designation: `b"\x1b(I1"` represents the half-width letter ｱ. Videotex
display controls are preserved as bytes, not executed. For example,
`b"\x9b6A"` encodes decrement flash and `b"\x9b1;24U"` defines a scrolling
area from row 1 through row 24. Its padded spelling, `b"\x9b001;024U"`,
selects the same rows and round-trips with both leading zeros intact on row 1.
A bare CSI byte or an ANSI terminal colour
sequence is not accepted. Videotex also admits IR 72 mosaics, IR 89 Arabic
(for example, `b"\x1b(kG"` for alef), and IR 128 supplementary graphics.
For example, `b"\x1b(|B\x1b(ue"` selects the acute accent and its Latin
base to encode “é”; `b"\x1b(|@ "` uses SPACE to encode a vector overbar.
These three designations are not valid in TeletexString.
VideotexString can also carry IR 108 (NAPLPS) segments.
For example, `b"\x1b%A~\\\x1b%@"` carries a tilde and backslash, then
returns to the preceding Videotex repertoire. With the default assignments,
`b"\x19He"` encodes “ë” and `b"\x1d\x7f"` encodes a solid block mosaic.
Those are single shifts. The shifted byte can also use its high-bit form:
`19 C8 65` and `1D FF` (hex) give the same graphics. Only the byte directly
after the shift has this option; the base letter of an accent is still primary
text. Writing preserves the original bytes. To keep supplementary graphics active for high
bytes, use `ESC }`; for mosaics use `ESC |`. For example,
`b"\x1b}\xc8e"` encodes “ë” inside the segment: the mark comes from the
supplementary set, but the base letter still comes from primary text.
For low bytes use `ESC n` for supplementary or `ESC o` for mosaic
graphics. Use SI (0F hex) to return to primary text. For example,
`b"\x1bnH\x0fe"` also encodes “ë”: SI makes the final `e` a primary letter.
The low-byte selection does not change how high bytes are read.
By default, each locking shift must use the newly selected set immediately. SHIFT OUT
(`0E`) selects the picture set for low bytes; for example, `0E 3D 5C C3`
encodes WAIT using both halves while both select that set. SI restores
primary text with the default G0 assignment. When the active low set has
94 cells, SPACE and DELETE are defined even at the start; DELETE is
not a repeatable character. The segment may also start with a cursor or
screen-format control. For example, `b"\x1c\x36\xff"` sets the cursor
address to row 22, column 95 inside IR 108. The codec checks the two
address bytes and preserves them; it does not operate a display or check
the dimensions of a particular screen. Text and blink controls are preserved
too. For example, the bytes `41 86 43` (hex) encode a primary A followed by
a repeat count of three; the codec returns those bytes, not an expanded string.
Both repeat commands require a preceding spacing graphic or SPACE. A cursor
coordinate does not count as one.

The default right-hand instruction set admits WAIT and selective RESET as
data: `BD DC C3` (hex), for example, preserves a wait interval but never
delays the application. Neither command changes the graphic sets. The
separate non-selective reset (NSR, `1F`) does restore both sets. The codec
accepts two address bytes in `40–7F` or `C0–FF` (either half per byte).
If either graphic is not an address byte, the pair denotes a reset without
positioning; neither byte starts another instruction. A control
in either position ends the reset and must itself be valid.
After returning to Videotex, a later segment may start normally if the
previous segment left all four slot assignments, both active slots and the
operand format at their defaults.
Otherwise start it with NSR.

Inside IR 108, a designation changes what a slot means; a shift selects
the slot. For example, `1B 2E 7B 19 FF` assigns the downloadable glyph
set to G2 and single-shifts its last glyph. The reader validates the
reference without requiring a downloaded font. If a changed slot is
already active, its new meaning takes effect immediately. See the
[assignment table](https://github.com/valkyoth/brynja/blob/main/release-notes/RELEASE_NOTES_0.34.3.md#naplps-slot-assignments)
for the supported sets and restrictions.

The codec reads POINT, LINE, RECTANGLE and FIELD in both XY and XYZ
form without drawing, projecting or clipping. Coordinate operands normally
occupy three bytes. For example, `A1 C0 AA C1 C2` (hex) selects one-byte
operands with DOMAIN and then gives SET and LINE an explicit start and end.
The short form of the last operand is preserved, not padded on write.
ARC and POLYGON also use the selected coordinate width. A circle can omit
its final point, and a polygon closes without repeating its first vertex.
For incremental drawing, the codec checks the colour packing count or the
step operand and packed movement instructions. It does not expand pixels,
test whether a polygon intersects itself, or execute a drawing command.
TEXT and TEXTURE attribute instructions may carry one optional size operand
at the active coordinate width. They do not change which bytes denote text.
SET COLOR, SELECT COLOR and BLINK carry palette data, not actions for
the application. Palette addresses use a separate DOMAIN width (one to
four bytes). For example, `BE C1 C2` selects drawing and background
addresses at the default one-byte width. After selecting supplementary or
mosaic graphics on the right, `ESC ~` restores the picture set and must be
followed by a picture instruction. Macro bodies are first checked against
the character sets and picture widths active at their start.
DEF and DEFT store rather than present: a shift inside either body does
not change the meaning of the next byte after END. DEFP keeps the shift.
END closes a definition; a new definition can also end the previous one.
Downloadable glyph and texture
definitions can be empty or mix supported text, shifts, controls and picture
instructions. A character-set change inside a glyph or texture still applies to
the next item after END, as does a change to the picture operand width. For
example, `84 41 BC 85` defines texture A with the operand-free SET COLOR
instruction followed by END. The codec does not draw the texture, expand
macros into the output or transmit data.

## Videotex macros and agreements

**Local macro references.** In an IR 108 segment, `80 21 41 85` defines
name 21 as the letter A. Following it with `1B 2E 7A 19 21` selects the
macro set in G2 and calls that name by single shift. The DER output keeps
both the definition and the call byte for byte. Validation uses the
caller's active charts and picture widths. A stored DEF body that was
not valid when defined must have a valid call before it is replaced,
cleared or the session ends. DEFT references have no presentation effect.

The parser follows nested calls without recursion. It borrows up to 96
bodies and remembers one completed transition per name. An intervening
definition or clear invalidates those results. Repeated calls in a
different state consume more of the caller's budget. Unresolved names,
a cycle through an active name and instructions split across calls are
rejected. CANCEL stops all active calls, not the surrounding input.

**Agreed contexts.** By default each IR 108 segment starts without names;
the whole value allows eight body-replay octets per input octet. For a
dictionary shared by a protocol, supply DEF/DEFT bytes to
`VideotexStringProfile::new(max_macro_octets).with_definitions(bytes)`.
The budget covers external bytes each time loaded plus the lengths of
bodies scanned on cache misses. Nested calls can require repeated scans
when the state changes. The limit for the whole value is the smaller of
`max_macro_octets` and eight times the combined byte length of the actual
contents and the supplied dictionary. Even `usize::MAX` keeps this cap.
The dictionary counts once when calculating this cap, but every reload
uses the budget. A valid multi-segment value can therefore return
`BasicError::MacroWorkLimit` even at the maximum caller setting.
Setting the budget to zero retains the ordinary
wire checks but prevents any extra body scan. On small targets, budget
stack space for 96 names, cached transitions and iterative call frames.

`BasicValue::kind()` identifies the universal type. Check `uses_agreement()`
on the value or its write plan to tell whether a nonstandard GeneralString
or VideotexString context was selected, even when the bytes also fit the
ordinary grammar. A tighter work budget alone does not set the flag.
The flag affects value equality but neither identifies the agreement nor
travels on the wire. Revalidate under the receiving protocol's profile.

`with_reentry(VideotexReentry::Retain)` keeps names, locks and DOMAIN
between segments of **one** DER value. `Fresh` explicitly restarts them.
The default `RequireReset` starts a new session and requires an initial
NSR after non-default register or width changes. Standard return always
restores the outer ISO 2022 state. No dictionary, rendering or transmission
is included in the output, and GeneralString does not gain these calls.

Use `with_presentation_sequences()` for NAPLPS streams that designate
a slot in advance or use separate locking shifts. It also checks Table 27
overlays (e.g. `19 4C 19 48 65`, underline followed by diaeresis and e)
as presentation sequences, not as new alphabet entries. All IR 108
profiles retain embedded protocol controls (00–06 and 10–17 hex) without
counting them as operands. They still count toward byte and replay limits.
A mark can select its primary base from any of the four slots.

Inside IR 108, `ESC k/l/m` are the alternate spellings of the three
right-hand locks. Supported C1 controls also accept their two-byte escape
forms; e.g., `41 1B 46 43` carries the same repeat as `41 86 43`. Writing
preserves the original spelling. These aliases do not apply outside IR 108.

## Primary controls

GeneralString and VideotexString preserve the initial IR 1 controls as
data. NUL and end-of-medium do not terminate a value; a data link escape
does not quote a DER escape sequence. The codec does not execute device
commands or process transport frames. Only GeneralString can
change its primary control set: `b"\x1b!E\x1a\x1b!@\x07"` selects IR 106
for SUB, then restores IR 1 for BEL. Each change must be followed by a
control from the selected set; a new value starts again in its initial set.
That first control may be ESC: for example, `b"\x1b!G\x1b\"H\x8b"`
selects the ESC-only IR 104, designates IR 107 and uses its partial-line-down
control. A designation without its first use is still rejected.
All 13 primary registrations have read/write examples. For example,
`b"\x1b!B\x1d\x1e"` carries the group and record separators of IR 48.
It does not split a Rust slice into records. The same registration does not
define locking shifts. See the [release notes](https://github.com/valkyoth/brynja/blob/main/release-notes/RELEASE_NOTES_0.34.3.md#registered-graphic-strings)
for the supported controls; registering a set does not enable all its commands.
For example, `b"\x1b!K\x1c\xff\x20"` is an IR 135 cursor address: its
two coordinate bytes are preserved, not rendered. Changing the designation
to IR 132 (`I`) makes that address invalid because its coordinates use
only bytes in the range 40–7F hex.

## Japanese CEX commands

JAPAN/MARC data has a special rule for the Japanese IR 74 control set.
Use `GeneralStringProfile::STANDARD.with_japan_marc_cex()` **only** by
agreement. With JIS X 0208:1990 (IR 168) active on the left,
`b"\x1b&@\x1b$B!!\x1b!F\x1cN!!\x1cO"` contains two complete IR 74
controls. Each is `1C` followed by one of `4E` through `53` (hex).
The default reader rejects CEX. The catalogue option does not admit any
other command or decode whole MARC records.

For a separate JIS C 6225:1979 (JIS X 0207:1979) agreement, this checkout
adds `GeneralStringProfile::STANDARD.with_jis_c6225_cex()`. The profile
checks the 52 assigned selectors and their operands only with IR 74 active.
For example, `b"\x1b!F\x1c\x22\x61\x72"` selects IR 74 and carries SAP(1,2).
No graphics plane is selected automatically. An unassigned selector or
private extension is an error. For CPT, provide the dot grid in an earlier
SCP or agree on an initial grid with `with_jis_c6225_grid(width, height)`.
The last CEX option selected replaces any earlier one. Check
`uses_agreement()` and retain the actual profile at protocol boundaries.
See the [shared rules and limits](https://github.com/valkyoth/brynja/blob/main/docs/x690.md#japanese-control-extensions).

## Display dimensions and resets

The display size is not present in the DER encoding. For IR 134 APA
choose the agreed display explicitly; otherwise the address is rejected.
Both coordinates widen when either dimension exceeds 63. Keep the same
profile when reading and writing.

```rust
use brynja_encoding_der::{BasicType, GeneralStringProfile};

let display = GeneralStringProfile::for_ir134(24, 40).unwrap();
let body = b"\x1b!J\x1fAA"; // address row 1, column 1
let value = display.from_contents(body, 6).unwrap();
assert_eq!(value.kind(), BasicType::GeneralString);
assert!(BasicType::GeneralString.from_contents(body, 6).is_err());
```

IR 135's non-selective reset also changes how subsequent bytes are read.
In `b"\x1b!K\x1f@@A\xa4\xc0"`, the two `@` bytes are the address, `A` is
primary text, and `A4 C0` (hex) is a POINT instruction with one data byte.
The codec preserves these bytes; it does not draw the point. In this
post-reset subset, SS2 and SS3 select one supplementary or mosaic character.
For example, `b"\x1b!K\x1f@@\x19He"` encodes “ë”: SS2 selects the diaeresis
and the following `e` is primary text again. All 32 picture opcodes
have a supported wire form with either coordinate format. Picture data normally uses GR (high
bytes). SHIFT OUT also selects it for GL (low bytes), so either half can
supply data until another lock changes that half. For example, after
`ESC | FF` (hex FF selects a mosaic), the next high byte is no longer
available to finish a picture instruction. Another non-selective reset
restores both halves. A macro, downloadable glyph or texture definition
can contain supported instructions. For example, in
`b"\x1b!K\x1f@@\x80A\x1bo!\x85@"` the mosaic shift is inside a stored
macro, so the final `@` is still primary text. Changing `80` to `81`
(define and present) keeps the shift, and that same `@` is rejected as a
reserved mosaic cell. The codec does not execute, expand or transmit
macros. Registered graphic sets can also change after reset. For example,
in `b"\x1b!K\x1f@@\x1b(I!\x1b-A\xa0"` the low byte after the first
designation is Katakana and the final high byte belongs to Latin-1. G1 is
already active on the right, so an extra right-lock would be rejected.
The same accent and base checks apply after a reset. For example,
`b"\x1b!K\x1f@@\x1b-J\xcc\xc2e"` carries an IR 142 underline and acute
accent on the primary letter `e`. Ending after the accent is invalid.
A bibliographic mark can require a different alphabet for its base;
the designation must actually select that alphabet before its first letter.
The codec preserves these bytes rather than converting them to Unicode.
To change the supplementary controls after reset, designate the new C1 set
and use a control from it immediately. For example, `b"\x1b!K\x1f@@\x1b\"B\x88X\x89"`
marks the letter X as non-sorting (IR 67); a picture instruction cannot
replace X. Another IR 135 non-selective reset restores IR 136. A primary
control-set change, in contrast, leaves both the graphics and C1 alone.
For example, `b"\x1b!K\x1f@@\x1b!@\x1f"` ends in an IR 1 separator,
not another reset needing an address. Inside a stored macro (DEF/DEFT),
changes to the primary controls are local; define-and-present, glyph and
texture definitions keep them. To end a definition after switching C1,
restore IR 136 first. A stored macro cannot rely on its own C1 change to
reinterpret a definition delimiter as data. Incomplete graphics are rejected.

A definition can also *contain* the first reset. For example, in
`b"\x1b\"F\x80A\x1b!K\x1f@@\xa4\xc0\x85"`, the POINT instruction belongs
to stored macro A. After END the ordinary character sets are back; appending
another POINT would fail. Change the macro command from `80` to `81`
(define and present) and a following POINT is valid. In a photographic
definition, reset changes the character sets but does not permit picture
instructions as text. Select IR 133 again to end that definition.

## Supplementary controls

GeneralString has no initial C1 set. Use `b"\x1b\x22A\x81"` for its first
IR 73 red-foreground attribute. In VideotexString the same attribute is just
`b"\x81"`: selecting the already active set again is rejected.
GeneralString can select IR 107 instead: `b"\x1b\x22H\x9b4m"` requests
underlining. TeletexString starts in IR 107, so the same command there is
just `b"\x9b4m"`. For underlined italics followed by a reset, use
`b"\x9b3;4mA\x9bm"`: the first command applies both attributes to A,
and the parameterless command requests the default rendition. The codec
validates and preserves the bytes; it does not render text or negotiate
a terminal’s optional page formats.
The IR 107 and Videotex CSI command sets are not interchangeable.
GeneralString can also select ISO 6429 (IR 77). For example,
`b"\x1b\x22C\x9b01C"` encodes a cursor-right control. The codec preserves
the bytes; it does not move a cursor. In addition to relative movement and
absolute positioning, it accepts next/preceding line and horizontal/vertical
tabulation. For example, `b"\x1b\x22C\x9b007G"` selects column 7 and
round-trips with both leading zeroes intact. Character/line edits, four
erase functions with selector lists, and horizontal/vertical scroll also round-trip. For
example, `b"\x1b\x22C\x9b002J"` preserves the erase-display selector 2;
selector 3 is not part of this registration's reviewed grammar. No bytes
of surrounding text are removed or rearranged.
Page counts and position reports are also validated. For example,
`b"\x1b\x22C\x9b01;2R"` represents a report of row 1, column 2. Reading
or writing it never asks a terminal for its position.
IR 77 rendition lists are edition-specific: `b"\x1b\x22C\x9b1;31m"`
round-trips the two selectors without styling any text. REP is admitted
after a complete graphic and is never expanded. The 58 ISO 6429:1983 commands use
their own parameter defaults. A font or device identifier is checked for
syntax, not registration. GeneralString rejects private commands by
default. If a protocol has agreed on their use, pass
`GeneralStringProfile::STANDARD.with_private_iso6429()` to read or build
a value with PU1/PU2 or private CSI framing. This grants no new escapes
to the other types. IR 77 also defines four strings (DCS, OSC, PM and APC). The codec
preserves their bytes through ST (`9C` hex); it does not interpret their
payload. A successful read does **not** make the bytes safe to print verbatim
to a terminal. The non-CSI cancel-character control likewise preserves the
preceding graphic instead of deleting it. Selected and protected areas
may overlap; command payload bytes do not count as text.
T.101 repeat has different operands in its two control sets:
`b"\x1b\"D\x98\x42X"` carries a count before the IR 6 letter X, while
`b"\x1b\"F\x90 \x86\x42"` takes the preceding SPACE as its operand.
Both round-trip without expanding the text. IR 136 can also repeat a spacing
byte from its primary, supplementary or mosaic set. A byte that merely looks
like a letter inside a command does not qualify. Its macro, glyph and texture
definitions admit empty bodies, directly invoked text and the same supported
IR 136 display and repeat commands as at top level. For example,
`b"\x1b\"F\x83\x7fA\x83B\x85"` defines slot 7F with text A, continues
at slot 20 with text B, and ends the definition. The codec preserves these
instructions without storing or rendering either glyph. A definition does
not designate the Macro or DRCS set: those designators are not registered
GeneralString alphabets. VideotexString has a separate IR 108 syntax.
EDC1–4 (91–94) are reserved and cannot be sent in conforming interchange.
In IR 133, `b"\x1b\"D\x90H\x91C"` selects a transparent foreground and
inverted three-phase flashing. A photo definition such as
`b"\x1b\"D\x95@!ABC\x95O"` carries the name `!` and body `ABC`.
Photo bodies can also use an already selected graphic set, including
complete multibyte characters and reviewed combinations such as an underlined
accented letter. Forward repeat takes just one character or one mark and
its immediate base; it does not repeat that entire three-part sequence.
Inside the photo definition, inserting `90 48` before `ABC` selects
transparent foreground; inserting `98 42` before `A` repeats that letter.
These are preserved instructions, not expanded text. A definition can also
designate a different graphic set or shift to an available set. For example,
`1B 28 49 21` switches to Katakana and supplies its first graphic. At the end
of a stored or transmit macro the caller's original set still applies; a
presented macro leaves Katakana active. Forward repeat still needs a direct
graphic, not a shift instruction. Transparent-data commands inside a photo
body are not supported. The codec does not store, call or transmit macros.

Definitions may switch control sets as well. In a photo body, for example,
`1B 22 48 8B` selects IR 107 and uses one of its controls; `1B 22 44 95 4F`
returns to IR 133 and ends the photo definition. An END byte under the
wrong control set does not close the definition. A stored macro is also
rejected if a switch would hide a raw terminator in the collected bytes.
A definition can contain a definition from the other control set, in
either order. Each must close under its own control set. For example,
`1B 22 44 95 41 41 1B 22 46 82 42 85 1B 22 44 95 4F` contains an
IR 136 transmit definition B inside a presented IR 133 photo definition A.
Within one control set a new definition ends its predecessor, so nesting
does not require a stack allocated from the input length.

## Bibliographic and terminal controls

GeneralString also supports selected bibliographic and terminal controls.
For example, `b"\x1b\"B\x88The\x89"` marks “The” as non-sorting text
in IR 67. The bytes are preserved; the crate does not sort records or
execute display commands. Each span must enclose at least one complete
graphic. Normally it ends with its matching delimiter. The active graphic set still
applies inside the span: Japanese two-byte characters, for example, cannot
be split by its end marker. Graphic designations and shifts persist after
the span. Different bibliographic attributes may overlap. Each needs
its own matching end and actual text; a keyword can contain an annotation,
but a keyword cannot open a second keyword. IR 67 and IR 124 have one exception
to the explicit-end rule: in `b"A\x1b\"B\x9eBC"`, the suffix `BC` runs to
the end of the value. The reader preserves the marker and the writer does
not add a terminator. The same registrations accept CUS (87 hex) between
two graphic strings to mark a sorting join; neither string is removed.
IR 40 uses a SPACE after CUS, an optional syllable break between nonblank
characters and an indicator before a non-standard character. The indicated
character must still be representable. IR 56 preserves the UK display
attributes; a colour or box control never assigns a graphic repertoire.

## Registered graphic repertoires

GraphicString, ObjectDescriptor and GeneralString accept spacing graphics from twenty
ISO 646 sets, including the Swedish basic and names variants, Norwegian
versions 1 and 2, and the Olivetti and IBM Portuguese and Spanish variants.
For example, `b"\x1b(J\\"` carries a yen sign in Japanese Roman (IR 14);
the same byte without that designation is a backslash in the initial IR 6.
The codec preserves those bytes rather than converting them to Unicode.
In IR 2, 25, 121 and 122, some punctuation changes meaning next to BACKSPACE.
For example, the comma is spacing punctuation on its own but represents a
cedilla next to BACKSPACE. In GeneralString, `b"\x1b(@c\x08,"` and
`b"\x1b(@,\x08c"` both represent ç in IR 2. The writer preserves the
input order. In IR 25, ç and é must use their own bytes. Register changes
and stacked overprints keep their wire order. A valid sequence of graphics
does not guarantee a particular display or a language-specific spelling.
They also accept the Japanese OCR sets and the E13B magnetic-ink alphabet.
For example, `b"\x1b(q%"` encodes a reverse solidus: byte 25 hex is the only
graphic in IR 95. This is a byte codec, not a recognizer for scanned text.
For bibliographic INIS data, the same types accept the ISO 646 subset
(IR 49), scientific extension (IR 50) and Cyrillic extension (IR 51).
For example, `b"\x1b(]:"` encodes Greek small alpha in IR 50; without
the designation, the same final byte denotes a colon.
Basic and extended bibliographic Cyrillic (IR 37 and 54), Serbocroatian
Cyrillic (IR 146) and Macedonian Cyrillic (IR 147) are also supported.
For example, the graphic byte `5C` hex is capital DJE (Ђ) after
`ESC ( {`, but capital GJE (Ѓ) after `ESC ( }`. The codec preserves
the designation; it does not translate either letter to UTF-8.
The four Nordic newspaper (NATS) sets are distinct too. For example,
`b"\x1b(D["` encodes Æ in the Finnish/Swedish additional set, while
`b"\x1b(F["` encodes Ä in the Danish/Norwegian additional set.
Both additional sets reject ordinary digits; the primary sets accept them.
In GeneralString, the newspaper control sets IR 7 and IR 26 can enclose
instruction text between SCD (0C hex) and ECD (0B hex). For example,
`b"\x1b!A\x0ctext\x0b"` preserves the four letters as instruction text.
The codec checks the graphic spelling, not what a typesetter would do.
The newspaper super-shift (1C hex) invokes one graphic from the other
designated set in GL, without changing the lock. For example,
`b"\x1b!A\x07\x1b-S\x1c\x60A"` encodes BEL, a single Hebrew alef
and an IR 6 A. A missing or ambiguous target is not inferred.
With the initial IR 1 controls the same two delimiter bytes instead mean
form feed and vertical tab.
For mosaics, the ASN.1 tag matters: `b"\x1b(d!"` encodes a graphic added
by IR 173 and is accepted in GraphicString, GeneralString and ObjectDescriptor.
VideotexString names the older IR 72 and rejects that same byte sequence.
The broad types also accept IR 47, 71 and 137, and spacing graphics and
accent sequences from IR 70 and 99. For example, `b"\x1b(b@\x1b(!@i"`
encodes Greek small iota with diaeresis and accent using revised IR 70.
At the same position in IR 99 the mark is a vector overbar, not a Greek
accent. None of these operations render a teletext page.
Bibliographic texts can also use IR 39 (African languages) and the spacing
characters of IR 38, 53 and 90. For example, `b"\x1b(M~"` encodes a
lateral click in IR 39. IR 90 also supports accented and underlined letters:
`b"\x1b(lLB\x1b(@g"` selects IR 90 underline and acute, then IR 2 for the
base letter. Without the second designation, `g` would be an IR 90 graphic,
not the Latin letter. IR 38 and 53 also support a sign spanning two letters:
5D hex precedes the first letter, then 5E (ligature) or 5F (double tilde)
precedes the second. Both halves must come from the same registration,
even if the letters come from a companion alphabet.
For IR 38, `b"\x1b(OB\x1b(Ke"` is é: the first designation selects
the acute accent, the second selects German IR 21 for the letter. Using
ASCII instead is outside this profile. Use the directly assigned IR 21
letters for Ä, Ö, Ü and their lowercase forms.
For IR 53 single accents, `b"\x1b(PH\x1b(@i"` encodes i with diaeresis;
`b"\x1b(PI\x1b(@u"` encodes u with umlaut. The mark precedes the
letter, and the designation between them selects the letter's alphabet.
The same rule applies to caron, horn and selected marks below a letter:
`b"\x1b(PR\x1b(BT"` encodes T with comma below (Ț). These examples
round-trip without testing the spelling of a word. IR 38 and IR 53 can
both stack marks on their own letters or those of the companion alphabet.
For example, `b"\x1b(PCV\x1b(@a"`
encodes a with circumflex above and dot below (ậ). The above mark is sent
first; the codec does not reorder marks or convert the bytes to Unicode.
Order matters for marks on the same side, too: in IR 53,
`b"\x1b(PEH\x1b(Bu"` encodes ǖ, while `b"\x1b(PHE\x1b(Bu"` encodes ṻ.
ANSEL uses `eh` and `he` for the same two stacks after its own designation.
For Arabic CODAR-U, `b"\x1b(__"` encodes alif (IR 59). Its 19 vocalization
signs are individual graphic cells: `b"\x1b(_A"` encodes fatha with shadda
on a bar. The codec preserves the selected form without shaping Arabic text.
In APL workspace interchange,
`b"\x1b(eL"` encodes quad (IR 68). The codec does not render overstrikes.
In the Greek and mixed Latin/Greek sets (IR 18, 19, 27 and 88), a letter
need not occupy the same byte as in another Greek set. In IR 18, for
example, `b"\x1b([A"` encodes lowercase alpha; in IR 19 the same
graphic byte is a Latin capital A. In bibliographic Greek IR 55, for example,
`b"\x1b(S\x22a"` encodes small alpha with acute: the mark comes before
the letter. The codec also preserves selected combinations of a breathing,
accent and iota subscript. For a thousands sign with small alpha, IR 31
uses `b"\x1b(Xa_"` (sign last), but IR 55 uses `b"\x1b(S5a"` (sign first).
The codec checks adjacent sign/letter pairs, not the value of a numeral
or Greek spelling. IR 31 can encode a breathing and accent together:
`b"\x1b(X7A"` is capital alpha with smooth breathing and acute. The `7`
is a single mark in this chart. IR 31's over-letter marks also come first:
`b"\x1b(X\x2fi"` encodes lowercase iota with acute and diaeresis.
These same three string types accept the Cuban, ISO 646 invariant, Irish
Gaelic and two Turkmen sets (IR 151, 170, 207, 230 and 232), plus the
spacing characters and combining sequences of bibliographic ANSEL (IR 231). For example,
`ESC ( ! B` selects the invariant set: an underscore is valid there,
but a dollar sign is not. In `b"\x1b(!Eb\x1b(Be"`, the ANSEL acute accent
precedes the ASCII `e`; the intervening escape selects ASCII. ANSEL's
ligature and double tilde each need matching halves on two letters.
As in IR 53, each base can take several upper marks followed by several
lower marks, including marks on each half of a spanning sign. For example, in `b"\x1b(!Eks!lr1"`
the ligature spans Ł and ł, with two dots below Ł and one dot below ł.
The sequence length is bounded by the input limit, not a mark buffer.
All five registered string types accept Japanese graphics in two-byte pairs.
For example, `b"\x1b$B$\x22"` designates IR 87 and encodes hiragana あ.
IR 168 starts with `b"\x1b&@\x1b$B"`; compared with IR 87 it adds two
characters in row 84. A missing second byte is an error.
For Chinese IR 165, `b"\x1b$(EVP"` designates the set and encodes 中.
Use these DER bytes, not UTF-8 or the G1 shift sequence used in ISO-2022-CN-EXT.
GraphicString, GeneralString and ObjectDescriptor can also encode 中 with
GB 2312-80 (`b"\x1b$AVP"`) and 가 with KS C 5601-1987
(`b"\x1b$(C0!"`). Neither registration belongs to TeletexString or
VideotexString. The Korean repertoire excludes local-use rows and later
additions such as the euro sign.
For the seven registered Chinese CNS planes, these three types use
`ESC $ (` and a final from `G` through `M`, followed by two graphic
bytes per character. For example, `b"\x1b$(HrD"` encodes the last
registered character of plane 2; replacing `D` with `E` is invalid.
These are not EUC-TW bytes. No transcoding or display is performed.
The same three types admit KPS 9566-97 with `ESC $ ( N`. Its local-use
positions are invalid for interchange. For Blissymbols, `b"\x1b$(FH+"`
encodes the directly assigned zoo symbol (row 40, cell 11).
Brynja reads a Blissymbol as a base followed immediately by at most one
of the 19 indicators, where IR 169 note 2 permits it and notes 3–9 do not
require a direct code instead. For example, `b"\x1b$(FH+#3"` adds Plural.
This order is a profile choice; the registration gives a combination
table but does not state the serialization order. Blank notes do not
authorize a modifier. Indicators never stand alone.
Those same three types accept the original Japanese 1978 set with
`b"\x1b$@"` and the separate JIS X 0212 supplementary set with
`b"\x1b$(D"`. Supply two graphic bytes per character: for example,
`b"\x1b$(D0!"` is assigned, but `b"\x1b$(D!!"` is not.
For JIS X 0213, designate plane 1 (2000) with `b"\x1b$(O"`, plane 2
with `b"\x1b$(P"`, or amended plane 1 (2004) with `b"\x1b$(Q"`.
For example, row 14, cell 1 (`b".!"`) is valid after `Q` but not after
`O`. The codec preserves the supplied designation; it never upgrades it.
All five registered string types can select Greek primary (IR 150):
`b"\x1b(!@S"` encodes capital sigma. The receive-only alias at position
5/2 is not accepted by this symmetric reader/writer.
Some sets use G1 instead. For example, `b"\x1b-L\x1b~\xb0"` selects
IR 144, invokes it for high bytes, and encodes Cyrillic capital А. Low
bytes still use the current G0 set. Each new string starts afresh; a bare
`B0` hex in the next string is not a Cyrillic character. For Hebrew alef
in IR 164, the corresponding first-use sequence is `b"\x1b-S\x1b~\xe0"`.
GraphicString, GeneralString and ObjectDescriptor also accept Arabic (IR 127),
Hebrew (IR 138 and IR 198), Thai (IR 166) and modern Greek (IR 227) in G1.
For example, `b"\x1b-i\x1b~\xa4"` encodes the euro sign; the same position
is unassigned in the older Greek IR 126. Hebrew IR 198 admits the two
direction marks; IR 138 does not. The codec preserves these bytes and does
not perform text layout or bidirectional rendering. IR 234 also accepts the
two embedding characters, two overrides, and pop. They are preserved even
when not paired. Applications displaying untrusted names or logs should
escape or visibly identify these characters; valid DER does not mean safe display.
All 43 registered 96-position sets now have a read/write example for these
three types. Some have only a few occupied positions: for example,
`b"\x1b-Q\x1b~\xc0"` is a box-drawing graphic; changing the final byte of
that string to `0xcf` selects an unassigned cell. For an IR 142 acute accent
on a Latin letter, use e.g. `b"\x1b-J\x1b~\xc2e"`. Prefix that letter with
underline (`b"\x1b-J\x1b~\xcc\xc2e"`) to underline the accented character.
IR 70, 90 and 142 preserve all thirteen accent-plus-SPACE forms, including
the deprecated spacing grave, circumflex and tilde. For new text prefer
their single IR 6 bytes. IR 156 uses the later 1994 edition and rejects
these three two-byte forms. This distinction does not apply to T.61's
thirteen separate marks or the three X3.110 display overlays: IR 99 and
128 require SPACE after a vector overbar, slant or underline to encode a
repertoire character; drawing it over another graphic is not such a character.
In IR 167, `b"\x1b-U\x1b~\xc8\xee"` encodes Arabic BEH followed by FATHA.
All eight vocalization marks are individual graphic characters; the codec
preserves their order without checking Arabic spelling or shaping the text.
IR 158 likewise encodes the spacing acute and high ogonek individually at
GR bytes A0 and B0. In IR 180, use the direct cell for one of the 16
precomposed uppercase tones. The remaining 44 take a single tone after
their base: `b"A\x1b-Z\x1b~\xb0"` denotes À. The designation selects
the Vietnamese chart in G1. An isolated tone, a second tone, or
a two-cell alternative for a directly assigned form is rejected.
These three types also accept ten Latin
registrations. For example, `b"\x1b-A\x1b~\xa4\x1b-b\xa4"` encodes
the currency sign (Latin-1) followed by the euro sign (Latin-9). The same
byte means a different character after the switch; the codec preserves
both designations. TeletexString and VideotexString do not admit these sets.
GeneralString, TeletexString and VideotexString can instead invoke G1 for
low bytes. For example, `b"\x1b-L\x0e0\x0fA"` encodes Cyrillic capital А
followed by Latin capital A. While G1 is active there, even `0x20` and `0x7f`
refer to its chart; they are not SPACE and DELETE. You can designate a new
G0 while G1 is active on the left: follow its designation with LS0 and the
first graphic of the new set. Once G0 is active again, a replacement G1
can use the right half (`ESC ~`) or the left half (LS1).
LS1 and LS1R can also put the same G1 chart on both sides. For example,
`b"\x1b-L\x1b~\xb0\x0e0\x0fA\xb0"` encodes two Cyrillic capital Аs,
a Latin A and another Cyrillic А. LS0 restores only the low range;
replacing G1 changes all ranges where G1 is currently in use. Each
selection must introduce an assigned graphic in the selected range.
GraphicString can encode “é” using IR 156: `b"\x1b-R\x1b~\xc2e"`.
The base letter comes from IR 6, GraphicString's initial G0. TeletexString
must select IR 6 for that letter; VideotexString does not admit IR 156.
For the Teletex supplementary number and
currency signs, use the IR 103 G0 designation followed by cells 2/6 and 2/8
(`b"\x1b(v\x26\x28"` for both). Control bytes such as CR and LF are
accepted in the applicable string types, never as ObjectDescriptor text.
For accented letters, both the accent and its base must belong to the
reviewed repertoire. For example, `b"\x1b(vB\x1b(ue"` selects the acute
accent and then the base letter `e` to represent “é”. A trailing accent
or underline is incomplete. These APIs keep the canonical octets, including an
admitted change of character set; do not interpret them as UTF-8 or Latin-1.
Unreviewed repertoire operations fail closed. See the
[exact profile](https://github.com/valkyoth/brynja/blob/main/release-notes/RELEASE_NOTES_0.34.3.md#registered-graphic-strings).

## Calendar and clock types

`BasicType::Date`, `TimeOfDay` and `DateTime` take the **wire contents**:
for example, April 12, 1985 at 10:15:30 local is `b"19850412101530"`
for DATE-TIME. Do not insert separators, a fractional part, or a zone.
DATE years are 1582–9999. `240000` means midnight at the end of the given
day; it is not rewritten as the next day. A seconds field of 60 is accepted
as a leap-second spelling, not proof of an actual insertion. Converting a
local value to an instant requires context outside this codec.

## Duration and TIME

For DURATION, use `BasicValue::duration_from_notation` for ASN.1 text and
`BasicType::Duration.decode_exact` for a complete DER element. For example,
`P0Y29MT0,00M` produces the contents `29MT0.00M`. The two fractional
digits matter. So does the final unit: `P29M` and `P29M0D` do not encode
alike. The codec does not convert months to days or minutes to seconds.

`BasicType::Time` uses a different tag (14) and retains the notation:
`15:28+01` is a clock with minute precision and a one-hour offset;
`P1D` is a one-day duration. Supply canonical contents to the writer:
`15:28+01:00` and decimal commas are rejected rather than repaired.
Local time, UTC (`Z`) and local time with an explicit zero offset (`+00`)
are not interchangeable. Dates can specify a century, year, month, day of
year, calendar date, ISO week or ISO week date. Only a date identifying a
specific day can be paired with a clock: `1985-W15-5T12Z` is valid,
`1985-W15T12Z` is not. Signed expanded years need not fit a machine
integer.

For second 60 with a known offset, the clock must map to 23:59 UTC
and, if dated, to the last UTC day of a month. For example
`2017-01-01T05:29:60+05:30` and `2016-366T23:59:60Z` both pass.
The test uses the inherited offset for a second endpoint. It never makes
up an offset for an unzoned local clock.

An interval can specify a duration, two endpoints, or a duration and one
endpoint. For example, `R2/12:30+02/13:30` retains the start's offset for
the end. Repeating `+02` at the end is not canonical DER; a different numeric
offset must be written explicitly. The endpoints must agree on precision.
`R/P1D` expresses unbounded recurrence but takes no more work to decode
than its input length implies. The codec validates notation: it does not
compare instants, compute elapsed time or execute a schedule.

## REAL

Use `BasicType::Real.decode_exact` followed by `real_parts()` to inspect a
REAL without rounding or evaluating its exponent. For example, decimal 0.375
has coefficient `b"375"` and exponent `b"-3"`; the binary representation is
an odd magnitude of 3 and a signed exponent of −3. The two bases are
preserved, not converted. To write, pass normalized `RealParts` to
`encode` with public staging memory and an octet ceiling, then use the
returned value’s `plan` and `write_exact`. Binary exponents can occupy
1–255 octets; decimal exponents are bounded by the caller's octet limit.

## OID-IRI

Use `BasicType::OidIri` for absolute text such as `/2/16` and
`BasicType::RelativeOidIri` for relative text such as `16`. These are
UTF-8 label paths, not dotted OIDs, URLs or filesystem paths. Both preserve
the exact bytes, without case folding, percent decoding or dot-segment
removal. Numeric labels need not fit a machine word. The non-ASCII
repertoire is pinned to assigned characters of ISO/IEC 10646:2011 within
the X.660 label ranges; see the packaged LICENSE-UNICODE for the data notice.
Successful decoding does not resolve a named arc, prove registration, or
establish that two spellings name different objects. Resolve relative paths
against the application's trusted starting node. Labels may contain invisible
or bidirectional formatting characters. Do not compare rendered labels to
decide identity; use the resolved identifier.

## Schema fields and work limits

Use `Schema::bind_open_pair` with the discriminator type, its canonical
contents (not the whole TLV), and the caller's mapping. Call `pair.schema()`
on the returned `OpenPair` to borrow one SEQUENCE with a required identifier.
The mapping chooses `Bound::Required(schema)`, `Bound::Optional(schema)`
or `Bound::Absent`. Absent forbids even an explicit NULL. Use the complete
SEQUENCE as a field when nesting; its components cannot be rearranged.
The library does not choose a mapping from an untrusted tag.

`OpenPair` only fits an identifier followed immediately by its value, if
present. If another field can intervene, or the value has a DEFAULT, use
`Schema::sequence` with an explicit field list. Pin the identifier with
`exact_contents` to the same selector used to choose the value schema.
Use `Field::defaulted` for a canonical default; `Bound::Optional` does not
enforce default omission.

`exact_contents` checks the constant when building the descriptor, including
the field's profile, enumeration or named-bit constraint. Construction is
outside the per-document budget. Use bounded, trusted descriptors and
reuse them instead of rebuilding them on each read.

Use `Schema::named_bits` for a NamedBitList. An ordinary BIT STRING retains
trailing zero bits and is not interchangeable with that schema.

In addition to the contents length, each Videotex field with an IR 108 entry
reserves its full replay allowance from the shared schema work limit. This
is the smaller of the profile limit and eight times the combined contents
and dictionary length. Unused allowance is not returned to siblings.
Budget this separately from DER framing. `Schema::traversal_storage::<N>()`
reports the target-specific bytes for the reader and schema level array,
not total stack usage. Allow for primitive calls, local buffers and compiler
temporaries as well. Choose a modest depth on embedded targets.

## Reader limits

Supply all eight limits explicitly using `DerLimits::builder()`: input bytes,
depth, nodes, children, identifier octets, length octets, value bytes and work.
`Reader::<STACK>::next_event()` walks the input without recursive allocation.
Use `DerElement::encoded()` for the original header **and** contents.
Successfully framing a value is not proof its contents are canonical:
call the appropriate typed decoder and apply the schema separately. A SET
and a SET OF use the same universal tag but different ordering rules.

## Writing one frame

Use `DerFramePlan::<STACK>::measure` with the tag class, number, constructed
bit, known contents length and limits. Pass an output slice of exactly
`plan.encoded_len()` bytes to `plan.write_exact(contents, output)`. A short
or long destination, a changed contents length, or a malformed constructed
payload returns an error without changing the destination. The plan does not
bind payload bytes: same-length primitive contents are opaque. Constructed
contents must consist entirely of complete child frames and share resource
limits with the outer frame. This API is for public data, not secret keys.

Neither the outer tag nor its children are checked against the type's form
or schema. For example, successful framing of universal 16 with the primitive
bit does not make it a valid SEQUENCE. Do not sign or trust an object on
the strength of framing alone. When assembling a tree bottom-up, each call
traverses the supplied constructed contents again and has its own budget.
Bound the aggregate work and staging buffers at the application level.

## What the reader guarantees

- **One traversal, one budget.** Work is the sum of the complete encoded
  lengths of the nodes admitted by that reader. A five-byte SEQUENCE
  containing a three-byte INTEGER costs eight units. Each container
  `decode` starts a new reader over its contents: it does not draw from
  the outer reader's work, node, or depth allowance. For a request-wide
  ceiling, use one event walk, or reserve a separate bounded allowance for
  every additional walk.
- **A container is not a schema.** The `CanonicalSequence`, `CanonicalSet`
  and `CanonicalSetOf` names refer to the outer form, nested framing and,
  for the SET types, direct-child ordering. They do not establish that each
  child's universal form or value is valid, or that it belongs in the
  enclosing schema. Do not treat their `encoded()` bytes as validated
  certificate data.
- **A stream is not a single document.** For a single signed object,
  require a first root of the expected type whose `encoded().len()`
  equals the full input length. Then consume the entire reader, checking
  every error and the schema, through `Ok(None)`. A matching length alone
  does not validate the contents; reaching end alone allows multiple roots.
- **Text is not an identifier.** IA5String admits ASCII NUL and controls;
  `as_str()` preserves them. Validate the target protocol's name or URI
  rules before using a value for identity, logging, or a C string.
  `UtcTime::year()` interprets 50–99 as 1950–1999 and 00–49 as 2000–2049
  ([RFC 5280 §4.1.2.5.1](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1)).
  `as_bytes()` preserves the two original year digits. This reader admits
  seconds 00–59, not a leap-second spelling of 60.
