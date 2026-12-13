# v0.35.0 — Standalone canonical CER input

Internal candidate for review. No registry uploads, façade additions or
release authorization. The standalone, unpublished
[`brynja-encoding-cer`](../crates/brynja-encoding-cer/README.md) crate
uses `no_std`, forbids unsafe code and depends only on the shared
`brynja-encoding-asn1` crate. BER and DER remain separate codecs.
PKI does not acquire a new decoding route.

## What to use

- `Reader` and free `decode_exact` check boundaries only. Frame events
  are provisional; only `finish` confirms a complete stream.
- `BasicType::decode_exact` checks a caller-selected untagged value.
  `Schema::decode_exact` and `Schema::decoder` check structured documents,
  including explicit and implicit tags, bound open values, associated types,
  required/optional/default fields and collection bounds.
- Get the exact received encoding from a checked document or node.
  Segmented strings also expose their logical payload in caller scratch.
  Input ceilings, slots, retained bytes, scratch and typed work are separate
  limits. Use public data only. Scratch and retained input are not erased.
- Walk `children(parent)` once per parent for linear traversal. A single
  `child(parent, field)` can still search siblings. Use `Node::index()`
  to descend, and `choice_leaf()` to identify a nested alternative;
  `choice()` continues to identify only the outer branch.
- Provision slots and traversal storage for the selected target. The reader
  stores one subtree boundary per slot and both selection indices. Check
  `size_of::<Slot>()` and `Schema::traversal_storage` when sizing buffers.
  The calling protocol chooses the schema and enforces any additional
  constraints.

## Canonical rules and limits

A constructed value must have an indefinite length; primitive values
must have minimal definite lengths. Long strings use primitive segments
of exactly 1,000 content octets except the final one. Each BIT STRING
count octet participates in that length. SET sorts untagged CHOICE fields
by their smallest possible tag, including nested alternatives. SET OF
compares complete received encodings. Explicit defaults are rejected.
Framing alone cannot certify any schema-dependent rule.

The existing Unicode 4.0 assignment boundary and registered-string
profiles apply. Only the six named JAPAN/MARC CEX commands are available
by agreement. The remaining JIS C 6225:1979 tables await the original
standard. No text sanitization, private-key decoding, CMS, signature
processing or implicit schema selection.

## Checks and next steps

The [clause map and recorded results](../assurance/cer-foundation/README.md)
cover both supported compiler endpoints, the offline archive, Cortex-M,
five hosted targets and two additional emulation runs. The packaged
consumer checks 39 CER cases and six fixed cross-codec examples; the
existing BER and DER checks run separately. These are first-party results.

Writing is scheduled for v0.35.1. The separate bounded BER work and
joint hour-long DER/BER/CER checks remain deferred to v0.35.2, not passed
or replaced by deterministic tests. The next publication checkpoint is
v0.35.3, subject to its own gate.
