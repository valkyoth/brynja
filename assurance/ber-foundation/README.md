# BER rule inventory and verification

v0.34.7 implements **framing**, not typed BER or an encoder. The public
[BER reader](../../crates/brynja-encoding-ber) and
[strict DER codec](../../crates/brynja-encoding-der) both use
[brynja-encoding-asn1](../../crates/brynja-encoding-asn1). Neither codec
depends on the other. The compatibility path remains PKI → DER → ASN.1.

## Authority and boundaries

Reviewed 2026-12-13 against the in-force
[ITU-T X.680 (02/2021)](https://www.itu.int/rec/T-REC-X.680/en) type context
and [X.690 (02/2021) with Erratum 1 (09/2021)](https://www.itu.int/rec/T-REC-X.690/en).
The erratum corrects the high-tag illustration (Figure 4); the identifier
tests exercise the transition at 31 and the continuation bits.
The [ledger](../../standards/source-policy.toml) binds all three sources
to this milestone and [BRY-REQ-ENC-0005](../../requirements/domains/encoding.toml).
Official English PDFs are **local only** under the
[rights policy](../../requirements/authority-claims.toml); their
[digests](../../references/LOCAL_SHA256SUMS), not their text, are tracked.

Only the grammar of a single frame is checked. An identifier is never an
instruction to run a decoder. Keep the original bytes for any later protocol
decision. The caller supplies four cumulative ceilings and the fixed stack
capacity. A tag must fit `u64`; a length and its absolute end must fit
`usize`. These are representation limits, not syntax decisions. Work is
bytes consumed plus elements begun. Empty feeds cannot replenish it. Costs
outside that accounting are constructing the fixed stack and making calls.

## Clause map

Each entry includes its numbered descendants unless split below. Ranges
are inclusive. Reader symbols in the first table are current; names in
the second are **future test obligations**, not test results. All BER
writer work (including definite and streaming forms) belongs to v0.34.9.
A writer test must check emitted bytes independently, not only decode them.

| X.690 | Framing obligation | Reader in v0.34.7 | Packaged test | Writer fixture for v0.34.9 |
| --- | --- | --- | --- | --- |
| 8.1.1.1–3 | One complete root; ordered fields and matching terminator | Reader::finish | mixed_nesting_preserves_every_original_span | exact spans; empty and trailing input |
| 8.1.1.4–5 | No subtype or encoding-instruction override | Reader::advance | every_two_octet_frame_matches_the_single_header_rule | unchanged wire form across constraints |
| 8.1.2.1–3 | Classes, short identifiers | Header::begin | all_tag_classes_low_high_and_maximum_number | each class at 0 and 30 |
| 8.1.2.4 | High identifiers, including 8.1.2.4.1–3 and corrected Figure 4 | Header::extend | malformed_headers_and_unrepresentable_numbers_are_distinct | 31, 127, 128 and maximum; reject leading zeroes |
| 8.1.2.5 | Constructed bit controls descent | Reader::begin | depth_zero_atomic_admission_and_sticky_failures | exact constructed depth |
| 8.1.3.1–2 | Definite or constructed indefinite only; the sender chooses a legal form | Header::extend | generated_mixed_trees_obey_independent_byte_and_node_counts | all legal form combinations |
| 8.1.3.3–4 | Definite contents extent, short form | Reader::enter | declared_size_is_checked_before_payload_or_descent | exact and oversized declarations |
| 8.1.3.5 | Long form including padding; 0xff reserved | Header::extend | all_legal_length_widths_and_short_long_boundary | zero, 127, 128, padded widths and 0xff |
| 8.1.3.6 | Indefinite marker and mandatory end, including 8.1.3.6.1–2 | Reader::advance | eoc_only_closes_the_immediate_indefinite_parent | nested empty and segmented values |
| 8.1.4 | Primitive bytes opaque; children within nearest definite ancestor | Reader::admit | definite_ancestors_bound_headers_payloads_and_terminators | children must fit, including their ends |
| 8.1.5 | Only 00 00 at the right level, never scan contents | Reader::close | mixed_nesting_preserves_every_original_span | data zeroes, missing and unmatched ends |
| limits | Cumulative bytes, nodes, work and depth | Reader::consume | exact_and_short_limits_do_not_reset_between_feeds | no partial commit at any ceiling |
| stack | Iterative close including zero-length children | Reader::close | deep_empty_frames_unwind_iteratively | nested completion within fixed space |

## Remaining type obligations

Use the [common type labels](../der-foundation/consumer/src/universal-tags.md)
from X.680 Tables 1 and 8, not the DER acceptance columns. Tag 0 is the
terminator above. Tag 15 and 37+ have no assigned type in this edition.
A syntactically valid identifier alone does not grant an assignment. The
same tag can have different meanings; a schema must select the reader.

Each family below is **pending** for both the v0.34.8 reader and v0.34.9
writer. The final column specifies independent positive and negative fixtures
for each direction. v0.34.10 must verify all three columns before broader
acceptance. No automatic dispatch of historical strings, CHOICE alternatives
or open types is permitted.

| X.690 | Universal tags | Reader and writer family | Required cases |
| --- | --- | --- | --- |
| 8.1.2.6–7 | schema | Effective identifiers | Selected alternative and information-object field tags, absent or ambiguous bindings |
| 8.2 | 1 | BOOLEAN | All nonzero true forms, false, wrong size and form |
| 8.3 | 2 | INTEGER | Minimal two's complement across sign boundaries; reject empty or redundant prefixes |
| 8.4 | 10 | ENUMERATED | INTEGER encoding plus schema membership and extension limits |
| 8.5 | 9 | REAL | Signed zero, special, binary and decimal forms; bases, scale, exponents, signs, invalid combinations |
| 8.6 | 3 | BIT STRING | Empty, padding counts, nonfinal fragment alignment, named bits, recursive segments |
| 8.7 | 4 | OCTET STRING | Primitive, empty and nested segments, bad segment type, aggregate budget |
| 8.8 | 5 | NULL | Empty primitive only; reject contents and constructed form |
| 8.9 | 16 | SEQUENCE | Ordered fields, optional and default present or omitted, unknown components |
| 8.10 | 16 | SEQUENCE OF | Empty and repeated items, ordering, type and count mismatches |
| 8.11 | 17 | SET | Permutations, duplicate or missing fields, explicit defaults |
| 8.12 | 17 | SET OF | Unsorted items, repetitions, invalid items and cardinality |
| 8.13 | schema | CHOICE | One selected alternative; no invented wrapper or fallback |
| 8.14 | schema | Prefixes and tagging | Encoding prefixes, explicit wrapper cardinality, implicit form and nesting |
| 8.15 | schema | Open type | Exactly one complete selected value; fail unknown bindings |
| 8.16 | 8 | INSTANCE OF | Identifier and explicit value relationship; reject conflicting types |
| 8.17 | 11 | EMBEDDED PDV | Identification alternatives and bounded data; incompatible identification |
| 8.18 | 8 | EXTERNAL | Direct and indirect references, descriptor, single value, octet and bit alternatives; reject conflicting selections |
| 8.19 | 6 | OBJECT IDENTIFIER | Packed first pair, arc boundaries, minimal base-128 groups, truncations |
| 8.20 | 13 | RELATIVE-OID | Independent arcs, no packing, empty or unterminated groups |
| 8.21 | 35 | OID-IRI | Primitive UTF-8 absolute notation, invalid root and separators |
| 8.22 | 36 | RELATIVE-OID-IRI | Relative notation, malformed UTF-8 and leading slash |
| 8.23 | 12,18,19,20,21,22,25,26,27,28,30 | Restricted character strings | Every repertoire separately; initial designations, escapes, announcers, controls, agreement, fragments, split code units and malformed endings |
| 8.24 | 29 | CHARACTER STRING | Identification and string-value, missing or incompatible syntax |
| 8.25 | 7,23,24 | ObjectDescriptor, UTCTime and GeneralizedTime | Underlying definitions, repertoires, offsets and precision; invalid calendar values |
| 8.26.1 | 14 | TIME | Lexical options, interval boundaries, UTF-8, invalid forms |
| 8.26.2 | 31 | DATE | Calendar boundaries, separator removal, impossible days |
| 8.26.3 | 32 | TIME-OF-DAY | Clock ranges, wrong punctuation or missing fields |
| 8.26.4 | 33 | DATE-TIME | Combined representation and invalid date/time boundaries |
| 8.26.5 | 34 | DURATION | Component order, fractions, notation transformation, empty values |

## Transfer syntax and exclusions

- §12.1–6: protocol layers must name and bind a transfer syntax deliberately.
  §12.2 identifies BER. The distinct §12.3 and §12.4 identifiers do not
  turn this parser into CER or DER. No negotiation or automatic fallback.
- §§9–11 impose CER/DER restrictions, not a second BER policy. In particular
  do not apply DER §11.4 state-selection rules to BER. Annexes A–C are
  reference examples and identifiers, not additional implemented APIs.
- The [shared foundation](../../crates/brynja-encoding-asn1/README.md)
  preserves the six opt-in JAPAN/MARC controls. The rest of the withdrawn
  JIS C 6225:1979 CEX table is deferred until the standard is available.
  Neither BER framing nor a tag selects this profile.

## Checks

Run `python3 scripts/pki/test-ber-framing.py` for the inventory and
dependency boundaries, then `python3 scripts/pki/check-der-consumer.py --require-complete`
to execute the isolated packaged contracts. The latter runs both compilers,
including the strict DER/PKI corpus with BER present. See the
[hosted results](../der-foundation/v0.34.7-platforms.tsv) for the frozen
platform matrix. These are first-party checks, not independent review.
