# v0.34.4 — Schema-aware constructed DER

Internal, unpublished milestone. The standalone `brynja-encoding-der` crate
adds [schema descriptors and a runnable example](../crates/brynja-encoding-der/src/schema.rs).
No dependency, default feature or PKI compatibility decoder was added.

## Choosing a schema

Declare the permitted alternatives separately for each field. For example,
a name field allowing only UTF8String and PrintableString cannot select
TeletexString by sending tag 20. A different field may add that alternative
without enabling any other registered string. An implicit alternative keeps
the selected primitive's validation rules. An explicit tag wraps one value.
The receiver never guesses a repertoire, retries another decoder, or derives
a private agreement from the input. Check `uses_agreement()` on primitive
values at protocol boundaries. Validation does not sanitize text for display.

Build schemas from trusted descriptors; ambiguity checks compare alternatives
pairwise. Flatten nested untagged CHOICEs or wrap them explicitly. The initial
candidate's lookup-only `bind_open` has been replaced by `bind_open_pair`.
The helper now returns an opaque `OpenPair` instead of two separable fields.
Use `pair.schema()` to borrow one SEQUENCE with a required identifier pinned
to the selector and a caller-declared value policy. `Bound::Required` needs
one matching value, `Bound::Optional` allows zero or one, and `Bound::Absent`
forbids any value, even NULL. The library does not choose protocol rules.

`exact_contents` validates constants immediately under their field's codec
and constraints. Bound the trusted descriptor inputs separately: construction
does not spend a document's work allowance.

| Type or rule | Enforced here |
| --- | --- |
| SEQUENCE / SET | Declared field membership, required and optional components, duplicates, DEFAULT omission, sequence positions or canonical class/number order. |
| SEQUENCE OF / SET OF | Element schema and inclusive cardinality; preserve sequence order or sort complete child encodings for SET OF. |
| DEFAULT | Supply a validated document. The writer omits matching encodings and the reader rejects explicit defaults. Use only for equality defined by canonical DER bytes. |
| ENUMERATED / named BIT STRING | Explicit minimal integer list, or shortened bit encoding with a significant-bit ceiling. The application defines the meaning of individual bits. |
| EXTERNAL / INSTANCE OF | Bind the reference(s) and transfer choice or the type-id and explicit value. ObjectDescriptor is opt-in. |
| EMBEDDED PDV / CHARACTER STRING | The six identification forms, absent descriptor and transfer octets. No interpretation of the character or data transfer syntax. |

These are explicit descriptors, not a compiler for arbitrary ASN.1 constraints.
General SIZE and integer ranges remain application checks. Descriptors are
finite and nonrecursive. Unknown fields are rejected, with no automatic
extension handling or opaque ANY. Reconcile these limits with the named
consumers before v0.34.6 acceptance.
The wire cases use [X.690](https://www.itu.int/rec/T-REC-X.690-202102-I/en)
§§8.9–18, 8.24, 10–11 (including the independent §8.14.4 tagging example)
and the associated types in [X.680](https://www.itu.int/rec/T-REC-X.680-202102-I/en)
§§36.5 and 44.5.

## Resource and byte ownership

`Schema::decode_exact` checks one complete document with an iterative reader,
a const-sized stack, caller-owned node slots and a separate schema work
allowance. Each IR 108 value now reserves its full bounded replay allowance
from that shared budget, including under the default Videotex profile.
Unused allowance is not refunded to other fields.
`Schema::traversal_storage` reports reader and schema stack structure sizes
for the selected target and depth, not the total stack requirement.
Inspect the original root or any child TLV without normalizing or
rebuilding signed bytes. Signature verification remains a separate operation.

`Schema::prepare` takes primitive contents, complete children or one complete
CHOICE alternative. It validates the staged value with the same reader.
Ordering and duplicate checks can take quadratic work; comparisons and staging
spend the same schema allowance as validation. Bound the total number of calls
when building a tree bottom-up. Scratch bytes, slots and child order may change
on error. Only `Document::write_exact` commits to the final, exact-size output.
Do not use these public buffers for private keys.

## Checks and boundaries

- `python3 scripts/pki/check-der-consumer.py --require-complete`: both Rust
  1.90.0 and 1.100.1, 273 packaged library tests, three reader contracts,
  doctests, 21 public consumer cases and 23 compatibility cases through each
  of the direct and PKI imports. Cortex-M is a compile check.
- [Initial platform record](../assurance/der-foundation/v0.34.4-platforms.tsv),
  [updated schema runs](../assurance/der-foundation/v0.34.4-schema-update-platforms.tsv)
  and [open-pair runs](../assurance/der-foundation/v0.34.4-open-pair-platforms.tsv):
  Linux x86-64, ARM64 and RV64, Apple Silicon, and Windows x64 MSVC on
  Brynja's host-CPU KVM guest. VBS and Memory Integrity were running;
  these were ordinary processes, not enclave tests. ARM64 and RV64 QEMU
  runs used the same binaries as the corresponding native runs.
- The [encoding reference](../crates/brynja-encoding-der/REFERENCE.md)
  preserves the detailed text, time, framing and compatibility notes.
  JIS C 6225 CEX beyond six agreed JAPAN/MARC controls remains the v0.34.6
  blocker. Secret output ownership is scheduled for v0.34.5. This is not a
  full-DER, BER, certification or independent verification claim.
