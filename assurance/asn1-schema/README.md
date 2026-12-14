# Shared ASN.1 type model · v0.36.0

[API and example](../../crates/brynja-encoding-asn1-schema/README.md) ·
[Requirement BRY-REQ-ENC-0010](../../requirements/domains/encoding.toml) ·
[Hosted results](v0.36.0-platforms.tsv)

This is the type layer for **normalized declarations with assigned keys**, not
a parser for ASN.1 notation. Callers expand component lists, assign numeric
keys and resolve textual names. The model checks all links, including
imports and unused definitions. It does not evaluate encoding instructions,
choose a transfer syntax or alter the DER, BER or CER schema APIs.

## Reference scope

The ITU in-force lists were checked on 2026-12-14. The selected English
editions are [X.680 (02/2021)](https://www.itu.int/rec/T-REC-X.680/en)
and [X.681 (02/2021)](https://www.itu.int/rec/T-REC-X.681/en). Neither
list showed a separate applicable correction. X.690's wire erratum does
not define this model. See [source URLs](../../references/LOCAL_SOURCES)
and [digests](../../references/LOCAL_SHA256SUMS); PDFs are local only.
The X.681 PDF and the visible catalogue text matched across two HTTPS
retrievals, the second using an independently resolved ITU address.

This table maps the **implemented subset** to exact public operations and
[package tests](../../crates/brynja-encoding-asn1-schema/tests/cases/).
Clause numbers refer to X.680 except where marked otherwise.

| Scope | API | Test names |
| --- | --- | --- |
| §8, Tables 1 and 8, §§17–29, 32–46; X.681 C.2–C.4: built-in and constructed identities, useful types and class order | `Builtin::tag`, `Kind`, `Tag`, `Schema::resolve` | `universal_assignments_and_distinct_identities`, `written_tags_inhibit_automatic_assignment_for_the_whole_list` |
| §§11–14: normalized identifiers and references, local/exported visibility, keyed imports | `Module`, `Definition`, `Name`, `Schema::check`, `module`, `definition` | `local_names_and_reference_grammar`, `every_import_and_local_reference_is_checked_even_if_unused` |
| §§13, 25, 27, 29–31: declaring module, selection, textual and automatic tags | `TagDefault`, `Prefix`, `Kind::Selection`, `Schema::component` | `imported_choice_keeps_its_own_environment_and_stable_keys`, `written_tags_inhibit_automatic_assignment_for_the_whole_list`, `referenced_tags_do_not_inhibit_automatic_assignment` |
| §31 and X.681 §14: implicit exceptions, fixed/open field shapes, opaque encoding prefix | `Kind::FixedField`, `Kind::Open`, `Kind::EncodingPrefixed`, `Resolved` | `prefix_mode_and_untagged_exceptions`, `nested_choice_checks_all_pairs_and_open_types` |
| §§25.6, 27, 29: distinguishable SET members, alternatives and an omittable SEQUENCE run through the next required field | `Schema::check`, `Outer` | `sequence_ambiguity_window_ends_at_first_required_component`, `nested_choice_checks_all_pairs_and_open_types` |
| §3.8.61 and §§25–29: finite structural recursion, independent of constraints | `Schema::check`, `Error::ReferenceCycle`, `Error::Unproductive`, `Error::ChoiceCycle` | `all_729_three_node_grammars_agree_with_finite_derivations`, `reference_cycles_and_required_cycles_are_distinct`, `mutual_recursion_across_modules_has_a_finite_exit` |
| Local resource and failure contract | `Limits`, `Slot`, `Schema::usage` | `exact_cost_and_one_short_failures_allow_immediate_reuse`, `deeply_nested_choices_use_caller_slots_and_fail_on_short_work` |

The recursion test compares the iterative implementation with a separate
bounded derivation search: nine productions at each of three nodes, all
729 combinations. It cuts off a repeated nonterminal on one branch and
checks every possible root. The test module uses automatic tags so that
tag ambiguity cannot stand in for the expected recursion result. Other
cases exercise ambiguity and untagged cycles separately. This is a fixed
first-party comparison, not independent certification or an exhaustive
proof for arbitrarily large graphs.

## Contract and limits

- A stable ID is a caller-provided `u32` key, not an array index or a
  capability. Inserting a row does not renumber other entries. IDs are
  meaningful only in their linked set. Module labels are unique within
  it; conflicting source module names need disambiguation before linking.
- Check every definition, including anonymous rows. Follow references to
  their effective base before deciding whether each type has a finite
  structural value. A CHOICE needs at least one finite branch, a record
  needs every required child and a collection can be empty **before**
  constraints. An untagged CHOICE exposes all of its alternative tags;
  an open field overlaps every tag.
- One slot per type holds the result, flags and two cursors, so neither
  graph depth nor component count increases the call stack. Two monotone
  passes each take at most one round per type for nonempty tables.
  Name and sibling comparisons can be quadratic. Nested alternatives can
  require repeated leaf searches. Every search step consumes the shared
  work budget; a charged key lookup can cost logarithmic time. Use finite
  application-specific budgets, including total text bytes, for public
  metadata. Exact accounting is implementation-specific.
- No partial schema escapes on failure. Slots are **public scratch** and
  may have changed; the next check initializes all used slots. Tests
  exercise exact limits, each limit one short, undersized storage, empty
  tables, a 256-level CHOICE chain and reuse after failure.

An omittable field does not distinguish OPTIONAL from DEFAULT yet. Values
(v0.36.1), [X.682](https://www.itu.int/rec/T-REC-X.682/en) constraints
(v0.36.2), information object binding, extension structure and
[X.683](https://www.itu.int/rec/T-REC-X.683/en) parameters (v0.36.3),
and codec projections (v0.36.4) are separate. No claim is made for those
operations, source compilation, or a full X.680–X.683 implementation.

## Offline replay

With the workspace index cached, both pinned Rust endpoints installed
and the Cortex-M target available for each, run from the repository root:

```sh
python3 scripts/pki/check-asn1-schema.py
```

The check packages the unpublished leaf, then builds the [external test
consumer](consumer/Cargo.toml) against that archive in a temporary directory.
Its relative paths are intentional: use the **exported** bundle, not this
template in place. The consumer uses an empty Cargo home, a generated
locked graph with exactly two local packages and no default features, and
the tests shipped in the archive. Existing workspace packages must not
depend on the model. There is no façade route at this milestone.

To repeat on another host, export to a **new** directory, copy that
directory intact and run the enclosed script:

```sh
python3 scripts/pki/check-asn1-schema.py --export target/asn1-hosted
python3 target/asn1-hosted/schema_hosted.py
```

For cross-linking, pass both `--target` and `--stage` to the exported
script (see `--help`). Staging is not execution. Verify the executable
digest at the destination, run each binary with `--test-threads=1` and
require each named case exactly once and a clean summary.

### Observed scope

Each of the [ten recorded executables](v0.36.0-platforms.tsv) passed
14/14 cases. Linux x86-64 and Apple Silicon built and ran on-host.
Linux ARM64 and RV64 ran cross-linked binaries on native machines.
Windows ran MSVC binaries in the dedicated Brynja x86-64 KVM guest
with host CPU and VBS active, not in an enclave. Both versions also
compiled for `thumbv7em-none-eabi`; no Cortex-M execution is claimed.

The digests identify those particular binaries, not reproducible build
claims. Subsequent changes to the packaged Rust files were comment-only.
The replay helper now preserves executable permissions when staging and
checks the consumer origin, exact test inventory and count. The native
record is not a claim that the helper itself ran on every host.
