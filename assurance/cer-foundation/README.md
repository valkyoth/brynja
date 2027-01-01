# CER reading, writing and X.690 package checks · v0.35.2

This is a first-party record for the
[standalone codec](../../crates/brynja-encoding-cer/README.md), **not** a new
claim for BER, DER, PKI, signing or CMS. A successful framing check is
not proof that contents are canonical. Choose the schema before decoding.
See the [syntax guide](../../docs/x690.md) for standalone and façade
imports, differences on the wire and the storage contract.

## Wire contracts

The numbers refer to [X.690 (2021) and Erratum 1](https://www.itu.int/rec/T-REC-X.690/en).
Use [X.680 (2021)](https://www.itu.int/rec/T-REC-X.680/en) §8.6 for
class/number order. The erratum corrects the high-tag illustration, not
the length rules. Tags are universal numbers before implicit tagging;
0 is the terminator and 15 is reserved. Each witness names a test, not an
exhaustive proof. A shared witness exercises the two routes against fixed
answers. See `BRY-REQ-ENC-0008` (reading) and `BRY-REQ-ENC-0009` (writing).

| Clauses | Public read operation | Public write operation |
| --- | --- | --- |
| §8.1, §9.1 | `Reader`, `decode_exact` (framing) | `raw::FramePlan::measure`, `write_exact` (non-universal outer framing only) |
| §§8.2–8.8, 8.19–8.26, 9.2, 11.1–11.4, 11.7–11.9 | `BasicType::decode_exact` with an explicit type and profile | `BasicType::prepare`, `write_exact`; `Schema::encoder`, `feed`, `finish` for known-length scalars |
| §§8.9–8.18, 9.3, 11.5–11.6 | `Schema::decode_exact` or `decoder`, `feed`, `finish` | `Schema::prepare`, `write_exact`, `write_to`; `sequence_writer` for ordered children |
| Local guarded binary profile | No private reader | `schema::secret::Destination::encode`, `into_region` with `secret-output` |

| Clause | Tags | Rule or boundary | Reader witness | Writer witness |
| --- | --- | --- | --- | --- |
| 8.1.1 | all | One element across chunks, exact end | `every_split_preserves_spans_and_terminators` | `minimal_headers_and_atomic_framing` |
| 8.1.2 | all | Class, form and minimal low/high tag; Erratum 1 | `high_tags_and_lengths_at_representation_boundaries` | `minimal_headers_and_atomic_framing` |
| 8.1.3 | all | Canonical length limits | `rejects_ber_and_der_length_alternatives_and_latches_error` | `minimal_headers_and_atomic_framing` |
| 8.1.4 | all | Primitive data skipped by length, not scanned | `every_typed_split_and_truncated_prefix` | `every_split_at_counted_and_uncounted_boundaries` |
| 8.1.5 | all | Terminator at its own nesting level only | `every_split_preserves_spans_and_terminators` | `explicit_wrapper_and_interrupted_terminator` |
| 8.2 | 1 | BOOLEAN | `boolean_and_null_exact_forms` | `integer_and_oid_constructors_preserve_width` |
| 8.3 | 2 | Minimal arbitrary-width INTEGER | `signed_integer_and_enumerated_keep_full_width` | `integer_and_oid_constructors_preserve_width` |
| 8.4 | 10 | ENUMERATED syntax and schema membership | `enum_and_oid_discriminators_check_syntax_and_membership` | `open_selectors_and_transfers_are_rechecked` |
| 8.5 | 9 | Exact binary, decimal and special REAL | `canonical_real_never_rounds` | `exact_real_parts_and_bad_alternate_spellings` |
| 8.6 | 3 | BIT STRING count, padding and segments | `bit_string_includes_unused_octet_at_each_boundary` | `every_split_at_counted_and_uncounted_boundaries` |
| 8.7 | 4 | OCTET STRING, exact payload and wire | `short_and_long_octets` | `three_writers_preserve_their_own_string_rules` |
| 8.8 | 5 | Empty NULL contents | `boolean_and_null_exact_forms` | `integer_and_oid_constructors_preserve_width` |
| 8.9 | 16 | SEQUENCE declaration order and membership | `every_typed_split_and_truncated_prefix` | `skips_defaults_but_never_skips_required_fields` |
| 8.10 | 16 | SEQUENCE OF minimum and maximum | `set_of_uses_full_tlvs_and_preserves_duplicates` | `one_slot_reused_under_exact_and_short_budgets` |
| 8.11 | 17 | SET, tag order independent of form bit | `set_order_compares_tag_class_then_number_not_pc_bit` | `nested_choice_set_and_explicit_tag_use_schema_order` |
| 8.12 | 17 | SET OF, ordered complete encodings | `set_of_uses_full_tlvs_and_preserves_duplicates` | `set_of_complete_tlvs_duplicates_and_sorting_cost` |
| 8.13 | schema | CHOICE, disjoint tags through nested alternatives | `construction_rejects_overlaps_through_nested_choices` | `nested_choice_set_and_explicit_tag_use_schema_order` |
| 8.14 | schema | Implicit and explicit prefixes | `x690_nested_untagged_choice_orders_by_lowest_possible_tag` | `nested_choice_set_and_explicit_tag_use_schema_order` |
| 8.15 | schema | Open values require a binding | `open_pairs_require_a_unique_matching_wire_selector` | `open_selectors_and_transfers_are_rechecked` |
| 8.16 | 8 | INSTANCE OF with bound transfer | `external_and_instance_of_require_the_bound_transfer` | `open_selectors_and_transfers_are_rechecked` |
| 8.17 | 11 | EMBEDDED PDV, identification alternatives | `pdv_and_character_string_bind_all_six_identifications` | `every_identification_matches_the_manual_envelope` |
| 8.18 | 8 | EXTERNAL and transfer syntax | `external_and_instance_of_require_the_bound_transfer` | `open_selectors_and_transfers_are_rechecked` |
| 8.19 | 6 | OBJECT IDENTIFIER, minimal groups | `oid_groups_wide_arcs_and_iris` | `integer_and_oid_constructors_preserve_width` |
| 8.20 | 13 | RELATIVE-OID without packed prefix | `oid_groups_wide_arcs_and_iris` | `integer_and_oid_constructors_preserve_width` |
| 8.21 | 35 | OID-IRI spelling | `oid_groups_wide_arcs_and_iris` | `oid_groups_wide_arcs_and_iris` |
| 8.22 | 36 | RELATIVE-OID-IRI spelling | `oid_groups_wide_arcs_and_iris` | `oid_groups_wide_arcs_and_iris` |
| 8.23 | 12,18,19,20,21,22,25,26,27,28,30 | Restricted strings as tagged octets | `string_thresholds_and_universal_octet_segments` | `string_thresholds_and_universal_octet_segments` |
| 8.24 | 29 | CHARACTER STRING, bound identification | `pdv_and_character_string_bind_all_six_identifications` | `every_identification_matches_the_manual_envelope` |
| 8.25 | 7,23,24 | ObjectDescriptor, UTC and GeneralizedTime | `utc_and_generalized_time_are_canonical_not_local` | `utc_and_generalized_time_are_canonical_not_local` |
| 8.26 | 14,31,32,33,34 | TIME, DATE, TIME-OF-DAY, DATE-TIME, DURATION | `time_intervals_and_useful_types_enforce_canonical_notation` | `time_intervals_and_useful_types_enforce_canonical_notation` |
| 9.1 | all | Indefinite constructed; shortest primitive | `rejects_ber_and_der_length_alternatives_and_latches_error` | `minimal_headers_and_atomic_framing` |
| 9.2 | schema | No nested, short nonfinal or empty fragments | `malformed_segments_do_not_start_assembly` | `every_split_at_counted_and_uncounted_boundaries` |
| 9.3 | 17 | SET uses lowest possible untagged CHOICE tag | `x690_nested_untagged_choice_orders_by_lowest_possible_tag` | `nested_choice_set_and_explicit_tag_use_schema_order` |
| 11.1 | 1 | TRUE requires FF | `every_boolean` | `integer_and_oid_constructors_preserve_width` |
| 11.2 | 3 | Zero unused bits and named-bit shortening | `all_final_padding_and_named_bit_shortening` | `bit_counts_named_shortening_and_limits` |
| 11.3 | 9 | Canonical REAL with no host rounding | `canonical_real_never_rounds` | `exact_real_parts_and_bad_alternate_spellings` |
| 11.4 | 27 | GeneralString designations and explicit profiles | `japanese_agreement_is_explicit_across_fragment_boundaries` | `japanese_agreement_is_explicit_across_fragment_boundaries` |
| 11.5 | 16,17 | Omit DEFAULT after full validation | `default_comparison_follows_entire_chosen_value` | `defaults_omit_exact_values_but_never_hide_duplicates` |
| 11.6 | 17 | SET OF: zero-pad for comparison only | `set_of_uses_full_tlvs_and_preserves_duplicates` | `set_of_complete_tlvs_duplicates_and_sorting_cost` |
| 11.7 | 24 | GeneralizedTime, fractional seconds without trailing zeroes | `long_generalized_time_fragments_but_numeric_types_do_not` | `utc_and_generalized_time_are_canonical_not_local` |
| 11.8 | 23 | UTCTime with seconds and Z | `utc_and_generalized_time_are_canonical_not_local` | `utc_and_generalized_time_are_canonical_not_local` |
| 11.9 | 14,31,32,33,34 | Time syntax and canonical interval and duration constraints | `time_intervals_and_useful_types_enforce_canonical_notation` | `time_intervals_and_useful_types_enforce_canonical_notation` |

## Scope and limits

- `Reader` reports frames and absolute offsets, not types. `BasicType`
  validates an explicitly selected basic value. `Schema` checks the
  complete tree; the incremental `Decoder` releases a `Document` only
  at successful `finish`. A node always points at the received encoding.
  No sorting, synthetic defaults, conversion or BER retry on input.
- Use `u64` identifiers and `usize` positions within the caller's framing
  and typed budgets. Slots and retained bytes are caller-owned, and joined
  strings need separate scratch. See `Schema::traversal_storage`; provision
  additional call stack for the selected character profiles. This is a
  public-data API with no clearing guarantee.
- String segments have primitive universal tag 3 or 4, including implicitly
  tagged wrappers. The BIT STRING count octet is included in each segment's
  content length. Full segments carry 999 payload bytes for bits or 1,000
  for octets. No empty tail. Character validation is on the assembled
  contents, so an individual multibyte character can cross a segment boundary.
- An untagged CHOICE uses the smallest possible class/number for SET sorting
  through up to 16 nested untagged choices. An explicit tag ends that search.
  The selected outer branch and the flattened leaf are both available.
  The latter follows declaration order, not tag order, and starts afresh
  inside an explicit wrapper.
  SET OF compares full sibling encodings. Open values require an explicit
  binding, not merely a well-framed unknown extension. Transferred octets do
  not establish that the embedded protocol or negotiated syntax is valid.
- Use the shared [ASN.1 foundation](../../crates/brynja-encoding-asn1/README.md)
  for repertoire boundaries. No arbitrary ISO 2022 rendering. The six
  JAPAN/MARC CEX commands, `1C 4E–53`, and the 52 assigned JIS C 6225:1979
  commands use [separate opt-ins](../../docs/x690.md#japanese-control-extensions).
  The [joint test](acceptance/src/joint.rs) exercises a split parameter
  list and malformed pattern data; the historical v0.35.2 platform runs
  predate this test.

### Output contract

- `raw::FramePlan` binds a non-universal identifier, form and contents length.
  It validates child framing only. Universal tags require typed writers.
  Typed preparation checks the complete staged encoding before an exact
  copy. Reuse child TLVs bottom up: every surviving descriptor must map
  to exactly one direct child.
- Ordering uses a caller index per supplied SET or SET OF component (none
  needed below two). Heapsort uses bounded storage and O(n log n) comparisons,
  charging the larger length for SET OF. Only the comparison pads with zeros.
  The input list is not reordered. Equal defaults count towards planning.
- A public scalar stream knows its total payload length. Only plain bit and
  octet strings emit directly. Other scalars validate in caller scratch
  before their first sink call, including named bits. Ordered parents can
  reuse slots and scratch across children. Sorted parents must be
  staged. A sink cannot roll back: on any failure discard all output,
  including the acknowledged prefix. Only successful completion counts.
- `secret-output` adds a guarded binary path. No sink, public value,
  public document or caller-visible encoded prefix on error. Tests cover
  exact output, failed/cancelled owners, scratch cleanup and explicit
  handoff. Crate unit tests also cover unwind; compile-fail examples check
  the ownership boundary. Lengths, structure, comparison costs, ordering
  and timing are observable. This is not a private reader.

## Reproduction

From the repository root:

```sh
cargo test --locked -p brynja-encoding-cer --all-features
python3 scripts/pki/test-cer-reader.py
python3 scripts/pki/check-cer-consumer.py --export /tmp/brynja-cer.tar
```

The export path must be new. The offline check packages the codec leaves
with the shared foundation and compiles a `no_std` consumer for Cortex-M.
It checks both graphs: no core dependency by default; only the CER leaf
and consumer may enable guarded output and import core. On Rust 1.90.0
and 1.100.1, debug and release, the ten public suites plus the
[separate consumer](consumer/src/lib.rs) total 68 tests, or 74 with six
guarded cases. The eight cross-codec and consumer cases include a fixed
1,001-octet value and exact destination contracts.
The reader tests compare complete and chunked selections at every split
of a nested CHOICE fixture. These examples do not replace joint acceptance.

Extract the tar in a fresh directory per build and run
`python3 der_hosted.py --cer-consumer` there. Linux ARM64 and RV64 use
`--qemu aarch64-unknown-linux-musl` and `--qemu riscv64gc-unknown-linux-gnu`
respectively, with `--keep-qemu-binaries NEW_DIRECTORY`. Copy the same
verified binaries to matching hardware for native replay. Cross-link MSVC
with `--stage-windows NEW_DIRECTORY`; neither cross-linking nor emulation
counts as native. Check the digest, execute each suite with
`--test-threads=1`, match every named pass and exact summary, then check
the digest again.

[Previous reader run](v0.35.0-platforms.tsv): 45 cases in seven suites.
[Initial reader and writer run](v0.35.1-platforms.tsv) before the raw-framing
and buffered-stream changes: twelve suites, 74 cases per
compiler and execution environment. Linux x86-64, Linux ARM64, Linux
RV64 and Apple Silicon used native CPUs; Windows x86-64 used the dedicated
Windows 11 host-CPU KVM guest with VBS and Memory Integrity active.
The two additional QEMU-user runs are separate. Total: 168 recorded rows,
120 distinct target/compiler/suite combinations and 1,036 passing cases.
These are retained first-party results, not a fresh run on every CI build
or independent verification. CI checks the record and reruns the offline
consumer.

## Joint X.690 acceptance

The [v0.35.2 platform replay](v0.35.2-platforms.tsv) includes the final
raw framing and buffered-stream behavior. It supersedes the earlier runs
for this candidate, without changing their history. The same five platforms,
two emulated targets and two compiler endpoints each ran the 74 cases above
and 45 more across eight [independent package graphs](acceptance/Cargo.toml).
That is 20 executable suites per compiler/environment, 280 rows and 1,666
passing cases, including repetitions. The ARM64 and RV64 native runs used
the exact QEMU-tested binaries. The Windows guest used the host CPU and
had VBS and Memory Integrity running. Cortex-M is compile-only.

Install the [pinned pyasn1 wheel](../ber-foundation/requirements-interop.txt)
as in the [BER checks](../ber-foundation/README.md#checks), then run:

```sh
python3 scripts/pki/check-x690-consumer.py --export /tmp/brynja-x690.tar
```

Use the same fresh-directory build procedure as above, replacing
`--cer-consumer` with `--x690-consumer`. The new export contains the
standalone CER routes, the untouched façade baseline, the optional CER
façade routes and three joint selections. Only the local package check
requires pyasn1. The archive builds and hosted binaries stay offline.

The [canonical examples](acceptance/src/canonical.rs) compare independent
fixed reader inputs and staged writer bytes, plus short sink writes at
1,000, 1,001 and 2,000 octets. [Joint examples](acceptance/src/joint.rs)
check the declared schema against each syntax separately. The
[Python check](../../scripts/pki/x690_interop.py) constructs 15 ASN.1
values, independently encodes them, and decodes each public wire answer
with no remainder. Joint routes also compare BER and DER output for the
1,001-octet value. SET OF comparisons keep duplicate counts. No private
output is in this transcript. These comparisons do not assume that a
third-party decoder rejects every noncanonical form.

The [host-only supplement](interop.rs) checks 12 more public cases on
both direct and façade imports at each compiler endpoint. Rust reads the
independently supplied bytes, checks their meaning and writes the value
from separate inputs. Python decodes the Rust result and compares the
complete encoding. These are not additional rows in the platform record.

| Case | Reference for the wire bytes |
| --- | --- |
| BIT STRING with 999, 1,000 or 1,001 data octets | pyasn1 for 999; X.690 §§8.6, 9.2 for both splits. The count octet leaves 999 data octets in a full fragment. |
| Named bits with trailing zeros; implicit \[0\] OCTET STRING | pyasn1 encodes the shortened nine-bit value and the tagged 1,001-byte value. Rust starts with three bytes for the named bits. |
| REAL in base 2 and decimal NR3 | pyasn1 for binary; X.690 §11.3.2 for decimal. The pinned encoder emits `75E-2` instead of `75.E-2`. |
| DEFAULT equal and unequal; untagged CHOICE inside SET | pyasn1 encodes all three. Under §9.3 the selected \[2\] precedes \[1\] because \[0\] is possible. Python decodes the selected fields in wire order, not a generic SET with CHOICE. |
| EXTERNAL and EMBEDDED PDV | pyasn1 models the selected associated structures (OID and octets), not arbitrary transfer syntaxes. |

The three clause-derived cases use [X.690 (2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en)
for their expected bytes and pyasn1 for decoding only. The supplement also
requires the CER reader to reject the corresponding pyasn1 0.6.5 encodings:
an oversized primitive BIT STRING and an oversized first fragment must
return `Fragment`; decimal REAL without the point must return `Contents`.
These three controls are separate from the 12 accepted cases.

This record does not satisfy the separate bounded BER or hour-long
DER/BER/CER obligations. They remain pending and block the tag.
