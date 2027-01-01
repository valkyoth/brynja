# BER rule inventory and verification

v0.34.10 checks [standalone BER acceptance](ACCEPTANCE.md) through
the packaged leaf and the default-off façade. The
[BER codec](../../crates/brynja-encoding-ber) and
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
to this milestone and [BRY-REQ-ENC-0005 through BRY-REQ-ENC-0007](../../requirements/domains/encoding.toml).
Official English PDFs are **local only** under the
[rights policy](../../requirements/authority-claims.toml); their
[digests](../../references/LOCAL_SHA256SUMS), not their text, are tracked.

`Reader` alone checks the grammar of a single frame. An identifier is never an
instruction to run a decoder. Keep the original bytes for any later protocol
decision. The caller supplies four cumulative ceilings and the fixed stack
capacity. A tag must fit `u64`; a length and its absolute end must fit
`usize`. These are representation limits, not syntax decisions. Work is
bytes consumed plus elements begun. Empty feeds cannot replenish it. Costs
outside that accounting are constructing the fixed stack and making calls.

## Clause map

Each entry includes its numbered descendants unless split below. Ranges
are inclusive. Reader symbols and test names below are checked by
[ber_progress.py](../../scripts/pki/ber_progress.py). The writer checks
compare emitted bytes against fixed answers in addition to decoding them.
Use `BerFramePlan::write_exact` for raw frames, `Schema::prepare` and
`Document::write_exact` for checked messages, and `StreamWriter` or
`Schema::encoder` for incremental public output.

| X.690 | Framing obligation | Reader in v0.34.7 | Packaged test | Writer fixture for v0.34.9 | Packaged writer tests |
| --- | --- | --- | --- | --- | --- |
| 8.1.1.1–3 | One complete root; ordered fields and matching terminator | Reader::finish | mixed_nesting_preserves_every_original_span | exact spans; empty and trailing input | frame_mixed_nesting_and_exact_destination, explicit_closes_and_exact_boundaries |
| 8.1.1.4–5 | No subtype or encoding-instruction override | Reader::advance | every_two_octet_frame_matches_the_single_header_rule | unchanged wire form across constraints | frame_short_minimal_and_padded_lengths |
| 8.1.2.1–3 | Classes, short identifiers | Header::begin | all_tag_classes_low_high_and_maximum_number | each class at 0 and 30 | frame_classes_high_tags_and_maximum_width |
| 8.1.2.4 | High identifiers, including 8.1.2.4.1–3 and corrected Figure 4 | Header::extend | malformed_headers_and_unrepresentable_numbers_are_distinct | 31, 127, 128 and maximum; reject leading zeroes | frame_classes_high_tags_and_maximum_width |
| 8.1.2.5 | Constructed bit controls descent | Reader::begin | depth_zero_atomic_admission_and_sticky_failures | exact constructed depth | frame_overflow_and_exact_resource_limits |
| 8.1.3.1–2 | Definite or constructed indefinite only; the sender chooses a legal form | Header::extend | generated_mixed_trees_obey_independent_byte_and_node_counts | all legal form combinations | frame_short_minimal_and_padded_lengths, frame_mixed_nesting_and_exact_destination |
| 8.1.3.3–4 | Definite contents extent, short form | Reader::enter | declared_size_is_checked_before_payload_or_descent | exact and oversized declarations | frame_overflow_and_exact_resource_limits |
| 8.1.3.5 | Long form including padding; 0xff reserved | Header::extend | all_legal_length_widths_and_short_long_boundary | zero, 127, 128, padded widths and 0xff | frame_short_minimal_and_padded_lengths |
| 8.1.3.6 | Indefinite marker and mandatory end, including 8.1.3.6.1–2 | Reader::advance | eoc_only_closes_the_immediate_indefinite_parent | nested empty and segmented values | frame_mixed_nesting_and_exact_destination, definite_primitive_splits_and_nested_empty_values |
| 8.1.4 | Primitive bytes opaque; children within nearest definite ancestor | Reader::admit | definite_ancestors_bound_headers_payloads_and_terminators | children must fit, including their ends | frame_mixed_nesting_and_exact_destination, explicit_closes_and_exact_boundaries |
| 8.1.5 | Only 00 00 at the right level, never scan contents | Reader::close | mixed_nesting_preserves_every_original_span | data zeroes, missing and unmatched ends | frame_mixed_nesting_and_exact_destination, explicit_closes_and_exact_boundaries |
| limits | Cumulative bytes, nodes, work and depth | Reader::consume | exact_and_short_limits_do_not_reset_between_feeds | no partial commit at any ceiling | frame_overflow_and_exact_resource_limits, nested_message_uses_one_budget |
| stack | Iterative close including zero-length children | Reader::close | deep_empty_frames_unwind_iteratively | nested completion within fixed space | definite_primitive_splits_and_nested_empty_values |

## Typed decoding and encoding

Use the [common type labels](../der-foundation/consumer/src/universal-tags.md)
from X.680 Tables 1 and 8, not the DER acceptance columns. Tag 0 is the
terminator above. Tag 15 and 37+ have no assigned type in this edition.
A syntactically valid identifier alone does not grant an assignment. The
same tag can have different meanings; a schema must select the reader.

Each family below has a reader and one or more named packaged tests.
The final column names the corresponding v0.34.9 packaged writer tests.
Applications select historical repertoires, alternatives and open bindings;
a tag cannot enable a decoder outside the supplied schema.

The closed constructors reject unknown fields. The opt-in
`sequence_extensible` and `set_extensible` support one extension region
with disjoint known identifiers. Under [X.680 §6](https://www.itu.int/rec/T-REC-X.680-202102-I/en),
an older sender can omit expected additions. The single-region API rejects
required additions at construction, accepts optional and defaulted additions,
and leaves version-specific presence checks to the protocol. Required root
components remain mandatory. `choice_extensible` preserves an unknown
alternative without giving it a known index. These and `opaque` retain one
complete framed value per unknown, not a claim of type validity.
`bind_open_table` looks up a completed, validated discriminator within the
same SEQUENCE; an unknown key never selects a default parser.

| X.690 | Universal tags | Type family | Reader in v0.34.8 | Packaged tests | Writer fixture for v0.34.9 | Packaged writer tests |
| --- | --- | --- | --- | --- | --- | --- |
| 8.1.2.6–7 | schema | Effective identifiers | Schema::choice | universal_numbers_and_constructed_bit_are_not_inferred, implicit_tag_keeps_the_selected_value_contract, ambiguous_schemas_are_rejected_before_receiving_data | Selected alternative and information-object field tags, absent or ambiguous bindings | implicit_explicit_and_choice_preserve_effective_form, bound_open_types_and_discriminator_table |
| 8.2 | 1 | BOOLEAN | BasicValue::boolean | boolean_all_octets_and_padded_lengths | All nonzero true forms, false, wrong size and form | boolean_true_false_and_null, signed_unsigned_boolean_and_bit_constructors |
| 8.3 | 2 | INTEGER | BasicValue::integer | signed_integer_boundaries_and_machine_projection | Minimal two's complement across sign boundaries; reject empty or redundant prefixes | signed_integer_and_enumerated_membership, signed_unsigned_boolean_and_bit_constructors |
| 8.4 | 10 | ENUMERATED | Schema::enumerated | enumerated_membership_and_extensions | INTEGER encoding plus schema membership and extension limits | signed_integer_and_enumerated_membership |
| 8.5 | 9 | REAL | BasicValue::real | binary_real_uses_base_scale_and_signed_exponent, real_special_values, decimal_real_field_grammar_and_signs | Signed zero, special, binary and decimal forms; bases, scale, exponents, signs, invalid combinations | real_preserves_binary_special_decimal_and_zero_forms, exact_real_parts_avoid_float_conversion |
| 8.6 | 3 | BIT STRING | BasicValue::bits | bit_string_segments_align_recursively_and_ignore_padding, named_bits_accept_trailing_zeros_but_not_unknown_positions | Empty, padding counts, nonfinal fragment alignment, named bits, recursive segments | segmented_bits_nested_alignment_and_named_positions, signed_unsigned_boolean_and_bit_constructors, typed_stream_checks_fragments_on_finish_and_limits |
| 8.7 | 4 | OCTET STRING | BasicValue::payload | nested_octets_keep_payload_and_original_terminators | Primitive, empty and nested segments, bad segment type, aggregate budget | nested_octets_and_segment_boundaries, sink_cuts_report_exact_acknowledgement_and_retire |
| 8.8 | 5 | NULL | BasicType::Null | null_is_always_empty | Empty primitive only; reject contents and constructed form | boolean_true_false_and_null |
| 8.9 | 16 | SEQUENCE | Schema::sequence | sequence_tracks_omission_and_explicit_default, extensions_preserve_unknowns_but_not_invalid_known_fields | Ordered fields, optional and default present or omitted, unknown components | sequence_and_set_use_declaration_indices_and_preserve_defaults, extension_placement_and_opaque_selection |
| 8.10 | 16 | SEQUENCE OF | Schema::sequence_of | collection_ordinal_order_and_count_bounds | Empty and repeated items, ordering, type and count mismatches | collections_preserve_order_and_enforce_one_item_per_child |
| 8.11 | 17 | SET | Schema::set | set_accepts_every_order_but_not_duplicate_alternatives, extensible_sets_keep_membership_and_disjoint_identifiers | Permutations, duplicate or missing fields, explicit defaults | sequence_and_set_use_declaration_indices_and_preserve_defaults, extension_placement_and_opaque_selection |
| 8.12 | 17 | SET OF | Schema::set_of | collection_ordinal_order_and_count_bounds | Unsorted items, repetitions, invalid items and cardinality | collections_preserve_order_and_enforce_one_item_per_child |
| 8.13 | schema | CHOICE | Schema::choice | choice_never_falls_back_to_unlisted_universal_types, opaque_and_extensible_choice_keep_frame_limits | One selected alternative; no invented wrapper or fallback | implicit_explicit_and_choice_preserve_effective_form, extension_placement_and_opaque_selection |
| 8.14 | schema | Prefixes and tagging | Schema::explicit | prefixes_preserve_forms_and_explicit_cardinality, implicit_tag_keeps_the_selected_value_contract | Encoding prefixes, explicit wrapper cardinality, implicit form and nesting | implicit_explicit_and_choice_preserve_effective_form |
| 8.15 | schema | Open type | Schema::bind_open_pair | open_pair_requires_one_binding_and_the_same_wire_selector, open_table_selects_from_completed_wire_discriminator | Exactly one complete selected value; fail unknown bindings | bound_open_types_and_discriminator_table |
| 8.16 | 8 | INSTANCE OF | External::instance_of | instance_of_matches_type_id_and_explicit_value | Identifier and explicit value relationship; reject conflicting types | instance_and_external_reference_encodings |
| 8.17 | 11 | EMBEDDED PDV | Identification::embedded_pdv | embedded_pdv_identification_and_data | Identification alternatives and bounded data; incompatible identification | embedded_pdv_and_unrestricted_character_identification |
| 8.18 | 8 | EXTERNAL | External::new | external_reference_combinations_and_encoding_alternatives | Direct and indirect references, descriptor, single value, octet and bit alternatives; reject conflicting selections | instance_and_external_reference_encodings |
| 8.19 | 6 | OBJECT IDENTIFIER | BasicValue::arcs | absolute_oid_root_pairs_and_large_arcs | Packed first pair, arc boundaries, minimal base-128 groups, truncations | object_identifiers_and_iri_alphabets, oid_constructor_handles_the_full_second_arc |
| 8.20 | 13 | RELATIVE-OID | BasicValue::arcs | relative_oid_unpacked_and_minimal | Independent arcs, no packing, empty or unterminated groups | object_identifiers_and_iri_alphabets, oid_constructor_handles_the_full_second_arc |
| 8.21 | 35 | OID-IRI | BasicType::OidIri | oid_iri_absolute_labels | Primitive UTF-8 absolute notation, invalid root and separators | object_identifiers_and_iri_alphabets |
| 8.22 | 36 | RELATIVE-OID-IRI | BasicType::RelativeOidIri | relative_oid_iri_labels | Relative notation, malformed UTF-8 and leading slash | object_identifiers_and_iri_alphabets |
| 8.23 | 12,18,19,20,21,22,25,26,27,28,30 | Restricted character strings | BasicType::CharacterString | every_restricted_repertoire_joins_octets_before_validation, noncanonical_designations_locks_and_single_shifts, japan_marc_is_explicit_and_limited_to_six_selectors, videotex_replay_is_bounded_across_fragment_boundaries, announcers_require_an_exact_caller_agreement, c1_and_single_shift_forms_stay_consistent | Every repertoire separately; initial designations, escapes, announcers, controls, agreement, fragments, split code units and malformed endings | repertoires_split_characters_and_agreement |
| 8.24 | 29 | CHARACTER STRING | Identification::character_string | unrestricted_character_string_syntax_and_transfer_octets | Identification and string-value, missing or incompatible syntax | embedded_pdv_and_unrestricted_character_identification |
| 8.25 | 7,23,24 | ObjectDescriptor, UTCTime and GeneralizedTime | BasicValue::temporal | legacy_clocks_offsets_precision_and_calendar, projections_keep_offset_precision_and_short_year, useful_types_can_split_across_any_octet | Underlying definitions, repertoires, offsets and precision; invalid calendar values | repertoires_split_characters_and_agreement |
| 8.26.1 | 14 | TIME | BasicType::Time | time_intervals_and_noncanonical_spellings | Lexical options, interval boundaries, UTF-8, invalid forms | modern_time_and_compact_date_forms |
| 8.26.2 | 31 | DATE | BasicType::Date | compact_date_boundaries | Calendar boundaries, separator removal, impossible days | modern_time_and_compact_date_forms |
| 8.26.3 | 32 | TIME-OF-DAY | BasicType::TimeOfDay | compact_clock_boundaries | Clock ranges, wrong punctuation or missing fields | modern_time_and_compact_date_forms |
| 8.26.4 | 33 | DATE-TIME | BasicType::DateTime | compact_date_time_boundaries, compact_views_keep_end_of_day_and_leap_seconds | Combined representation and invalid date/time boundaries | modern_time_and_compact_date_forms |
| 8.26.5 | 34 | DURATION | BasicValue::visit_duration | duration_order_fractions_and_zeroes, duration_visits_original_units_without_converting_to_seconds | Component order, fractions, notation transformation, empty values | modern_time_and_compact_date_forms |

## Incremental decoding and storage

`Schema::decoder` processes each chunk against cumulative limits; only
`Decoder::finish` produces a document. The common checks apply to every
typed row, including untagged and implicitly tagged values:

- `every_split_and_bytewise_preserve_exact_ranges`
- `truncation_trailing_data_and_terminal_errors`
- `no_result_from_short_slots_join_or_retention`
- `exact_cumulative_limits_do_not_reset_between_feeds`
- `empty_values_and_traversal_stack_have_explicit_bounds`
- `tag_alternatives_and_sibling_checks_consume_typed_work`

Nodes keep their original ranges; the caller retains all bytes during a
streamed read. A logical value may also borrow joined bytes from a second
buffer. Clocks preserve explicit precision; calendar interpretation and
negotiated transfer syntaxes remain protocol responsibilities.

## Output lifecycle

A stream is provisional until successful finish. Only the public sink can
observe a prefix. Guarded output has no sink; destination and joined
workspace have separate clearing obligations. The following tests cover
these contracts independently of the clause map:

- Writer: `sink_cuts_report_exact_acknowledgement_and_retire`
- Writer: `dishonest_sink_or_unwind_cannot_resume`
- Writer: `definite_primitive_splits_and_nested_empty_values`
- Writer: `nested_message_uses_one_budget`
- Writer: `explicit_closes_and_exact_boundaries`
- Writer: `typed_stream_checks_fragments_on_finish_and_limits`
- Writer: `guarded_primitive_transfer_cancellation_and_unwind`
- Writer: `guarded_integer_contents_and_workspace_lifetime`
- Writer: `guarded_constraints_charge_the_full_enumeration`
- Writer: `guarded_node_capacity_is_bounded`
- Writer: `guarded_nested_segments_transfer_and_cleanup`
- Writer: `mixed_public_fields_choice_tags_and_collections`
- Writer: `binary_profile_checks_selected_leaves_and_extensions`
- Writer: `early_length_and_late_slot_or_field_failure_clear_output`

## Transfer syntax and exclusions

- §12.1–6: protocol layers must name and bind a transfer syntax deliberately.
  §12.2 identifies BER. The distinct §12.3 and §12.4 identifiers do not
  turn this parser into CER or DER. No negotiation or automatic fallback.
- §§9–11 impose CER/DER restrictions, not a second BER policy. In particular
  do not apply DER §11.4 state-selection rules to BER. Annexes A–C are
  reference examples and identifiers, not additional implemented APIs.
- [ECMA-35 §§8, 15.2](https://ecma-international.org/wp-content/uploads/ECMA-35_6th_edition_december_1994.pdf):
  registered strings start with X.690 Table 3. ACS requires a schema-bound
  eight-bit prefix. No seven-bit or separate ECMA-43 environment is selected.
  The C1 form and SS2/SS3 area must stay consistent in a code.
  A restricts designations to G0; an explicit list of locking shifts or
  single shifts restricts the respective family to the announced members.
- X.680 §46.2 excludes end-of-day midnight for GeneralizedTime, unlike
  TIME-OF-DAY and DATE-TIME. §47.3 gives UTCTime its own signed offset syntax.
- [ISO 6093:1985 §8.3](https://cdn.standards.iteh.ai/samples/12285/039296509e8b40f3b25ba025de60365d/ISO-6093-1985.pdf#page=7)
  applies through X.690 §8.5.8. A zero NR3 exponent needs a plus sign;
  BER permits more than one zero digit, unlike DER §11.3.2.6.
- The [shared foundation](../../crates/brynja-encoding-asn1/README.md)
  preserves the six opt-in JAPAN/MARC controls. A separate opt-in
  [JIS C 6225:1979 profile](../../docs/x690.md#japanese-control-extensions)
  checks all 52 assigned CEX commands after fragment assembly. Neither
  BER framing nor a tag selects either agreement.

## Checks

Run `python3 scripts/pki/test-ber-framing.py` for the inventory and
dependency boundaries, then `python3 scripts/pki/check-der-consumer.py --require-complete`
to execute the isolated packaged contracts. The latter runs both compilers,
including the strict DER/PKI corpus with BER present. Run
`python3 scripts/pki/check-ber-consumer.py` for the two public and two
guarded imports plus the no-BER baseline. The [v0.34.10 release notes](../../release-notes/RELEASE_NOTES_0.34.10.md)
summarize the platform results.

Both the v0.34.10 component and final checks require `--ber-interop` on
**both** consumers. The archive commands without it are local development
checks only. Install the [pinned test wheel](requirements-interop.txt) in
a clean, activated virtual environment from the repository root:

```sh
python3 -m pip --isolated install --no-deps --only-binary=:all: --require-hashes -r assurance/ber-foundation/requirements-interop.txt
python3 scripts/pki/check-der-consumer.py --require-complete --ber-interop
python3 scripts/pki/check-ber-consumer.py --ber-interop
```

Pip verifies the wheel digest at installation. The comparison checks the
distribution and imported module versions, not the integrity of an existing
Python environment. [The public comparison](interop.rs) builds a SEQUENCE
of INTEGER, OBJECT IDENTIFIER and OCTET STRING using both the staged and
typed stream APIs. In each of 1,584 cases per compiler, compare the emitted
bytes against the independent BER encoder and check its decoder returns the
original values with no remainder. Sizes are 0–260, 511, 512 and 513;
chunk widths are 1, 7 and 128, each in both length modes. This test-only
tool is not in the crate or its dependency graph. This is interoperability
evidence for the stated subset, not independent verification of the codec.
