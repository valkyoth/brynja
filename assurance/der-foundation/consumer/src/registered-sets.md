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
coverage. “Open” means no separately reviewed route for that registration;
it does not assert that every corresponding byte sequence is rejected.

| ISO section | Witnesses | Open registrations |
| --- | --- | --- |
| 2.1 | 4:1b284123 6:41 13:1b284931 14:1b284a5c 15:1b28595d 21:1b284b5b 69:1b28667b 72:1b286440 89:1b286b47 102:1b287541 103:1b287621 128:1b287c21 | 2 8-1 8-2 9-1 9-2 10 11 16 17 18 19 25 27 31 37 38 39 47 49 50 51 53 54 55 57 59 60 61 68 70 71 84 85 86 88 90 91 92 93 94 95 96 98 99 121 122 137 141 146 147 173 |
| 2.2 | 150:1b28214041 151:1b2821415c 170:1b2821425f 207:1b28214340 230:1b28214460 231:1b28214521 232:1b28214631 |  |
| 2.3 | 100:1b2d411b7ea4 101:1b2d421b7ea1 109:1b2d431b7ea1 110:1b2d441b7ea1 126:1b2d461b7ec1 127:1b2d471b7ec7 129:1b2d7d1b7eff 138:1b2d481b7ee0 144:1b2d4c1b7eb0 148:1b2d4d1b7ea1 153:1b2d4f1b7eb0 156:1b2d521b7ea1 157:1b2d561b7ea1 164:1b2d531b7ee0 166:1b2d541b7ea1 179:1b2d591b7ea1 198:1b2d5e1b7efd 199:1b2d5f1b7ea1 203:1b2d621b7ea4 226:1b2d661b7ea1 227:1b2d691b7ea4 | 111 123 139 142 143 152 154 155 158 167 180 181 182 197 200 201 204 205 206 208 209 234 |
| 2.4 | 42:1b24402121 58:1b24415650 87:1b24422422 149:1b2428433021 159:1b2428443021 165:1b2428455650 168:1b26401b24427425 | 169 171 172 183 184 185 186 187 202 228 229 233 |
| 2.5 | 1:07 106:1b21451a | 7 26 36 48 74 104 130 132 134 135 140 |
| 2.6 | 73:1b224181 107:1b22488b | 40 56 67 77 105 124 133 136 |

Sections 2.7 (individual control functions) and 2.8 (other coding systems)
are not G or C **sets**. In particular, IR 108 is a named additional
VideotexString registration, not a way to count more graphic or control sets
in this table. The separate type-specific limits and tests for TeletexString
and VideotexString remain in the release notes.

All section 2.2 entries have witnesses. IR 231's witness is for its
spacing characters only; ANSEL combining sequences remain open.

For each open entry, review the registration sheet, permitted tags, designation,
invocation, unassigned cells and revision history before moving it to the
witness column. Add tests for invalid and interrupted forms as well. If an
entry needs an exclusion or a later milestone, record the reason and obtain
an explicit scope decision; moving an ID alone is not release acceptance.
