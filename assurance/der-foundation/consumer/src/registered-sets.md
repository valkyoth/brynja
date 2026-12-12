# DER registered-set inventory

The denominator for the broad registered-string types is the [archived ISO register](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/ISO-IR.pdf),
sections 2.1–2.6 (747,159 bytes, SHA-256 `1ea727bfbaca524f3ebe431d3a5b0cf428f606d264393694471db7c7389dc5ff`).
These sections list 132 graphic sets and 23 control sets. Count registrations,
not available final bytes: revisions can share a final byte, and a withdrawn
entry still appears in the index. Do not silently substitute its successor.

Each witness below is `registration:hex-contents`. The external consumer reads
this table and round-trips the literal contents under GeneralString, and also
under GraphicString and ObjectDescriptor for graphic sets. IR 6 and IR 1 use
their initial state, so those witnesses need no designation. A witness shows
one usable encoding, **not** complete repertoire, canonicality or invocation
coverage. All 155 registrations are accounted for: 154 have positive
witnesses and one is not applicable to canonical GeneralString.

The same 154 entries are checked against all five tags. For TeletexString
and VideotexString, expected acceptance follows the separate finite lists in
X.680 Table 8; the fixture uses each service's initial registers and rejects
redundant default designations. IR 72 and IR 173 share a designation; the
IR 173 witness uses a cell not assigned in IR 72, so it cannot pass under
VideotexString as an IR 72 graphic. IR 108 is tested separately as a coding
system. Each accepted case must read and write the exact input bytes.

| ISO section | Witnesses | Not applicable to canonical GeneralString |
| --- | --- | --- |
| 2.1 | 2:1b284024 4:1b284123 6:41 8-1:1b284340 8-2:1b28445b 9-1:1b284560 9-2:1b28465b 10:1b28475c 11:1b284840 13:1b284931 14:1b284a5c 15:1b28595d 16:1b284c40 17:1b285a5d 18:1b285b41 19:1b285c61 21:1b284b5b 25:1b285223 27:1b285540 31:1b285859 37:1b284e5f 38:1b284f34 39:1b284d7e 47:1b28565f 49:1b28577c 50:1b285d3a 51:1b285e40 53:1b285066 54:1b28515f 55:1b28533b 57:1b285424 59:1b285f5f 60:1b286023 61:1b286123 68:1b28654c 69:1b28667b 70:1b28625c 71:1b28634f 72:1b286440 84:1b286740 85:1b28685d 86:1b28697e 88:1b286a77 89:1b286b47 90:1b286c60 91:1b286d5d 92:1b286e5c 93:1b286f25 94:1b28707c 95:1b287125 96:1b287231 98:1b28733d 99:1b287465 102:1b287541 103:1b287621 121:1b28775e 122:1b28785e 128:1b287c21 137:1b287921 141:1b287a5b 146:1b287b5c 147:1b287d5c 173:1b286421 |  |
| 2.2 | 150:1b28214041 151:1b2821415c 170:1b2821425f 207:1b28214340 230:1b28214460 231:1b28214521 232:1b28214631 |  |
| 2.3 | 100:1b2d411b7ea4 101:1b2d421b7ea1 109:1b2d431b7ea1 110:1b2d441b7ea1 111:1b2d401b7eb0 123:1b2d451b7eff 126:1b2d461b7ec1 127:1b2d471b7ec7 129:1b2d7d1b7eff 138:1b2d481b7ee0 139:1b2d491b7ea4 142:1b2d4a1b7ed5 143:1b2d4b1b7ea0 144:1b2d4c1b7eb0 148:1b2d4d1b7ea1 152:1b2d4e1b7eaa 153:1b2d4f1b7eb0 154:1b2d501b7ea2 155:1b2d511b7ec0 156:1b2d521b7ea1 157:1b2d561b7ea1 158:1b2d581b7ec0 164:1b2d531b7ee0 166:1b2d541b7ea1 167:1b2d551b7eea 179:1b2d591b7ea1 180:1b2d5a1b7eb5 181:1b2d5b1b7ee1 182:1b2d5c1b7ea8 197:1b2d5d1b7eab 198:1b2d5e1b7efd 199:1b2d5f1b7ea1 200:1b2d601b7ea2 201:1b2d611b7ea2 203:1b2d621b7ea4 204:1b2d631b7ea4 205:1b2d641b7ea4 206:1b2d651b7ea4 208:1b2d671b7efb 209:1b2d681b7eab 226:1b2d661b7ea1 227:1b2d691b7ea4 234:1b2d6a1b7eda |  |
| 2.4 | 42:1b24402121 58:1b24415650 87:1b24422422 149:1b2428433021 159:1b2428443021 165:1b2428455650 168:1b26401b24427425 169:1b242846482b 171:1b2428472721 172:1b2428487244 183:1b2428496168 184:1b24284a225b 185:1b24284b756c 186:1b24284c5c2f 187:1b24284d2c3a 202:1b24284e7e4f 228:1b24284f2e22 229:1b2428507e76 233:1b2428512e21 |  |
| 2.5 | 1:07 7:1b214107 26:1b21430a 36:1b21441d 48:1b21421d1e 74:1b21461e 104:1b21471b284921 106:1b21451a 130:1b21481c 132:1b21491c407f1f7f4007 134:1b214a001108141e41127f1b2840270827 135:1b214b1cff201a091f407f 140:1b214c1f |  |
| 2.6 | 40:1b22458a 56:1b224089 67:1b22428854686589 73:1b224181 77:1b224385 107:1b22488b 124:1b26401b22428b 133:1b224481 136:1b224688 | 105 |

Sections 2.7 (individual control functions) and 2.8 (other coding systems)
are not G or C **sets**. In particular, IR 108 is a named additional
VideotexString registration, not a way to count more graphic or control sets
in this table. The separate type-specific limits and tests for TeletexString
and VideotexString remain in the release notes.

All 63 section 2.1 registrations have a graphic witness. The examples for
IR 2, 25, 121 and 122 use spacing characters; they do not establish support
for backspaced diacritics. Separate external fixtures exercise both orders,
stacks, switches and the two directly encoded exceptions in IR 25 note 2.
IR 90 has a separate external fixture for
an underlined accented letter with its base in IR 2.

All section 2.2 entries have witnesses. The inventory row uses an IR 231
spacing character. Separate external fixtures exercise its acute accent
and both two-letter marks, plus a circumflex/dot-below stack on ASCII a.
Each spanning sign also has a round-trip fixture with lower marks on both
letters; negative fixtures change the second half or replace its base with a symbol.
For IR 53 and IR 231, the two-above fixtures preserve macron/diaeresis
in both orders on small u and dot above/caron on capital S. Longer
stacks, including upper marks on the two halves, have matching negative
controls for vertical order and missing or mismatched right halves.

All 43 section 2.3 entries have witnesses. These show one valid character
per registration, not that every assigned sequence works. IR 142 also has
fixtures for letter and spacing accents and underlined graphics; the deprecated spacing
grave, circumflex and tilde remain outside the profile. IR 167 fixtures
preserve an isolated vocalization mark and a marked letter in both left
and right invocations. IR 158 fixtures preserve the acute and high ogonek
without requiring a base. IR 180 has a separate 16-direct/44-composite test;
its five combining tones cannot stand alone. Separate IR 234 fixtures
preserve direction marks, embeddings, overrides and pop without rendering.

All 19 section 2.4 entries have witnesses. The Blissymbol witness is a
directly encoded base symbol. The [base/indicator matrix](ir169-notes.txt)
also checks every pair on all three broad types. Each line is a numbered
row of the IR 169 symbol list, in column order. A dash denotes an empty
Notes cell; other tokens give the printed note numbers in order. The
consumer interprets these numbers separately from the compact library
lookup. Indicators are not admitted as standalone graphics.

All 13 primary control sets in section 2.5 have witnesses. IR 104 has only
ESC; its witness uses ESC to designate Katakana and then encodes a graphic.
The package consumer also pairs each C0 change with every explicit graphic
and C1 designation in the inventory and checks exact-byte reading and writing.
IR 6 starts designated, so its plain ASCII witness is not an ESC-first case.
These witnesses do not establish support for all terminal commands.
After IR 135 reset the package also tests every ordered pair of primary
control witnesses. IR 1 needs an explicit designation in this context.

Nine of ten §2.6 sets have witnesses. IR 124's revision prefix distinguishes
its partial-line controls from the older IR 67.
After IR 135 NSR the consumer composes all ordered pairs of these nine
witnesses. Explicitly selecting the active set again must be rejected.
The definition tests combine each of the 13 primary sets with each of the
nine supplementary sets, close all five kinds of definition at END and at
a following DEF, and check the primary set on the far side of the delimiter.
The graphic rows also supply one directly invoked operand per registration
for repeat, photo, macro, glyph and texture examples before and after reset.
IR 128/129 are locked for these post-reset operands: a single shift used in
the earlier inventory witness has expired. This checks which set supplies
the bytes, not whether an implementation can render or execute them.

The consumer also puts the designation or shift *inside* each of the
eight kinds of definition, before and after reset. It tests each of the
132 graphic registrations with a complete operand and with the last byte
removed. IR 6 is selected after leaving ASCII, so its example cannot pass
without actually changing the register. After reset IR 128/129 use the
already designated G2/G3 slots. Separate fixtures check which changes
survive the end of a stored or presented macro.

The control-set matrix places one independently chosen first use of each C0
beside an example for each supported C1, then returns to the defining C1.
It checks both explicit END and a chained definition. A second attempt to
select the same C0 after the close must succeed for stored/transmit bodies
and fail as redundant for presented bodies. IR 104 uses ESC itself; IR 135
uses an address command so the experiment tests designation, not reset.
Separate reset fixtures start each of the eight forms in an ordinary
text chart, reset inside it, then probe the suffix with a letter, a
primary control and a picture instruction. They distinguish retained state
from restored state, not just acceptance of the reset bytes themselves.

The [pairing matrix](registered_inventory/pairs.rs) combines the 89 G0
examples with all 43 G1 examples under each of the five tags. It tries
both designation orders, then a dual invocation followed by LS0, for
57,405 cases. Each check uses the tag's initial chart and independent
service lists. For graphic-only tags the third form must fail, even if
both examples are admitted separately: these tags have no C0 for LS1.
For the nine C1 entries, keeping operands but substituting the seven-bit
ESC Fe spelling must fail in the outer eight-bit code. This says nothing
about an independent coding system entered by a separate escape sequence.

### Why IR 105 has no positive GeneralString example

The package consumer also replays the four graphic rows after an IR 135
non-selective reset. It uses SS2/SS3 for the implicitly designated IR 128/129
and omits the redundant right-lock for G1. These single shifts are provided
by the reset C0 set; they are not positive witnesses for the IR 105 C1 set.
The [IR 105 registration](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/105.pdf)
specifies an ISO 4873 Level 2 or Level 3 version as its field of use. NSR
establishes T.101 registers, not that version. The lower-slot argument
below applies to explicit graphic designations, not to the reset itself.

1. [IR 105](https://standards.iso.org/iso-iec/tr/2375/ed-1/en/105.pdf)
   assigns only SS2 and SS3. Each selects **one graphic from an already
   designated G2 or G3**. Neither is standalone data; neither designates a set.
2. [X.690 (2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en)
   §8.23.5.2 Table 3 starts GeneralString with IR 6 in G0 and IR 1 in C0,
   not with a G2 or G3 set. §11.4 requires the lowest register defined for
   the entry, not the lowest *unused* register.
3. The four graphic tables in the pinned index exhaust this inventory.
   Sections 2.1, 2.2 and 2.4 give a G0 route for 63 + 7 + 19 entries;
   §2.3 gives a G1 route for the other 43. The historic short multibyte
   designations and the IR 168 revision still select G0. Thus none of
   the 132 graphic entries can first be designated into G2 or G3 under
   that rule. A previous use of G0 or G1 cannot change this.

This is a conclusion about canonical **GeneralString in the pinned register**,
not about every ISO 2022 profile, BER, or single shifts inside the separate
Videotex IR 108 coding system. Reopen it if the register or the normative rule
changes. **Accepted for v0.34.3:** retain IR 105 in the denominator, with no
positive witness. A rejected input is regression evidence, not a 155th
successful round trip. This decision does not waive any repertoire gaps.

For any new entry, review the registration sheet, permitted tags, designation,
invocation, unassigned cells and revision history before moving it to the
witness column. Add tests for invalid and interrupted forms as well. If an
entry needs an exclusion or a later milestone, record the reason and obtain
an explicit scope decision; moving an ID alone is not release acceptance.
