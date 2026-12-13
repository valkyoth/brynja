# How v0.34.10 checks standalone BER

The [clause map](README.md) names the reader, writer and packaged tests
for each rule. This page maps them to **downstream** examples. The
[consumer](consumer/src/lib.rs) uses only public APIs from unpacked crates;
it has no workspace paths, allocator, generated bindings or CMS schema.
See the [import guide](../../crates/brynja-encoding-ber/README.md#imports).

## Five independent dependency selections

[The package check](../../scripts/pki/check-ber-consumer.py) creates an
offline Cargo project. It checks the active packages, their local manifest
paths and the selected codec features for each invocation, then compiles the
library for Cortex-M. Test bodies compile even without the host test harness.

| Selection | What the consumer can use | Hosted cases |
| --- | --- | ---: |
| `baseline` | Façade with no features. No BER in the resolved build graph. | Compile only |
| `direct` | BER leaf and shared ASN.1 only | 13 |
| `direct-secret` | Leaf with `secret-output`, plus `brynja-core` | 15 |
| `facade` | `brynja::ber` via `ber`, including a strict PKI control | 14 |
| `facade-secret` | `ber-secret-output` and `brynja::core`, also with the PKI control | 16 |

Each selection gets its own Cargo invocation. Features can unify when other
dependencies request the same package; the baseline is not a claim about
every downstream graph. A lockfile alone does not tell which features ran.

## Independent answers

[Values](consumer/src/values.rs) and [structures](consumer/src/structures.rs)
supply literal received encodings, separately chosen public API inputs and
semantic assertions. For every paired example, the reader checks the whole
input, every two-part split with an empty feed, and every proper prefix at
end of input. The writer checks sizing, typed staging and exact commit. A
short destination must remain unchanged. The bytes after a valid commit are
not part of the output.

[The Python model](../../scripts/pki/ber_answers.py) separately builds
61 expected encodings from values, not from Rust output. It checks the
complete multiset emitted by each route, including repeated examples. The
set spans universal numbers 1–36 except reserved 15. End-of-contents is a
framing delimiter, not a stand-alone value. Choices and tags require schema
context even where they use the same bytes as another example.

| X.690 | Universal numbers | Consumer function | Meaning checked |
| --- | --- | --- | --- |
| 8.1 | All | `pair`, `receive`, `cumulative_limits` | Identifiers, definite and indefinite lengths, mixed nesting, exact spans, completion and budgets |
| 8.2–5, 8.8 | 1, 2, 10, 9, 5 | `scalars` | Two true representations, signed widths, enumeration, scaled base-8 REAL and NULL |
| 8.6–7 | 3, 4 | `fragments` | Primitive and segmented bits and octets, padding and joined payload |
| 8.9–12 | 16, 17 | `fields_and_defaults`, `collections` | Required and optional fields, DEFAULT present or absent, SET order, duplicate collection members |
| 8.13–15 | Schema | `choice_and_tags`, `open_values_and_opaque_policy` | Implicit high tag, explicit wrapper, selected arm, open selector and opaque policy |
| 8.16–18, 8.24 | 8, 11, 29 | `associated_types` | INSTANCE OF and EXTERNAL use different descriptors; EMBEDDED PDV and CHARACTER STRING carry identification and octets |
| 8.19–22 | 6, 13, 35, 36 | `object_identifiers` | Absolute and relative identifiers, multi-octet arcs and IRIs |
| 8.23, 8.25 | 7, 12, 18–22, 25–28, 30 | `repertoires` | ObjectDescriptor and every restricted character family, primitive and fragmented |
| 8.25–26 | 14, 23, 24, 31–34 | `clocks` | UTC and generalized time, TIME, compact dates, clocks, combined date-time and duration |

The [required pyasn1 comparison](README.md#checks) independently encodes
and decodes 23 matching forms per route and decodes four more by value:
TRUE, binary REAL and segmented BIT STRING and OCTET STRING. It also checks
1,584 records per compiler for a separate three-field schema. It does not
supply an oracle for all types. Exact bytes are checked for chosen forms
and received spans; arbitrary BER has no unique byte representation.

## What remains the caller's job

- **Select a syntax and a schema.** Under §12 choose BER before parsing.
  The façade checks that PKI still rejects indefinite and nonminimal lengths.
  Never retry a DER error with BER. A frame is not a typed value. An unknown
  extensible CHOICE in the example retains its exact bytes but has no choice
  index or typed value. A malformed known arm still fails. An open table
  binds a selector and its value in one SEQUENCE only. Later CMS profiles
  own cross-structure checks, authenticated bytes, DER-only fields and any
  further restrictions.
- **Keep public buffers public.** Bound input, depth, nodes, work and joined
  values. Provide slots, stack and retained bytes for the whole operation.
  The caller owns input, staging, scratch, slots and retention on every
  exit, including failure or interruption. Public operations do not clear
  them. [The stream examples](consumer/src/boundaries.rs) check short writes
  and a missing required field after the header has already escaped. Treat
  all sink bytes as provisional; discard the entire message unless
  `finish()` succeeds. Use a staged commit when rollback is necessary.
- **Separate guarded output from decoding.** [The guarded examples](consumer/src/guarded.rs)
  check INTEGER construction, region transfer, segmented output and cleanup
  after a late workspace error. The caller retains the source owner.
  The destination guard clears on failure or drop; transferring a region
  transfers that duty. Joined scratch is cleared on exit. This is a bounded
  binary output profile, not a private reader. Structure, lengths, validity
  and timing must be public. Budget stack space for the actual target.
  Review all copies and clearing paths separately before using a schema
  containing secrets; no promise covers forgotten owners, aborts or registers.

For repeatable inputs see the [two archive exports](../der-foundation/README.md#replaying-the-packaged-platform-checks)
and [platform results](../der-foundation/v0.34.10-platforms.tsv). These
are functional checks of portable code, not certification or a claim that
every possible BER representation has been tested.
