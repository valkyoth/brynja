<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-encoding-cer">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-encoding-cer">Docs.rs</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/docs/RELEASE_PLAN.md">Release Plan</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/docs/threat-model.md">Threat Model</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/SECURITY.md">Security</a>
</div>

<br>

<p align="center">
  <a href="https://github.com/valkyoth/brynja">
    <img width="840" src="https://raw.githubusercontent.com/valkyoth/brynja/main/.github/images/brynja.webp" alt="Brynja security-first Rust cryptography and secure protocols overview">
  </a>
</p>

# brynja-encoding-cer

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Enable `cer` on `brynja` for `brynja::cer`, or use this standalone crate. Select CER explicitly; it is not a permissive mode of DER.

Read and write ASN.1 **Canonical Encoding Rules** (CER) in `no_std` Rust without
allocation. The reader checks the bytes actually received. It never retries
them as BER or converts them to DER. Use the separate
[BER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-ber)
or [DER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der)
codec when a protocol calls for those rules.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Exact and incremental framing, original offsets, explicit resource ceilings | ✅ | ❌ |
| Minimal primitive lengths, indefinite constructed forms and exact terminators | ✅ | ❌ |
| BOOLEAN, INTEGER, ENUMERATED, NULL, REAL, OIDs and IRIs | ✅ | ❌ |
| Bit, octet and restricted character strings, including 1,000-octet segmentation | ✅ | ❌ |
| Time types, dates, durations and intervals | ✅ | ❌ |
| SEQUENCE, SET, OF, nested CHOICE, tagging, OPTIONAL and DEFAULT | ✅ | ❌ |
| Bound open fields, EXTERNAL, INSTANCE OF, EMBEDDED PDV and CHARACTER STRING | ✅ | ❌ |
| Six optional JAPAN/MARC IR 74 CEX commands | ✅ | ❌ |
| Complete Japanese JIS C 6225:1979 CEX command and operand tables | ✅ | ❌ |
| Measured, staged writing, SET sorting and DEFAULT omission | ✅ | ❌ |
| Public streaming for scalars and ordered children | ✅ | ❌ |
| Guarded binary output with the optional `secret-output` feature | ✅ | ❌ |

## Choose an import

Choose the façade or the smaller standalone package:

```sh
cargo add brynja --no-default-features --features cer
# Or:
cargo add brynja-encoding-cer --no-default-features
```

With the façade use `use brynja::cer::{BasicType, CerLimits, DecodeLimits};` for the reader
below. For a smaller dependency graph use the standalone crate as shown.
Select `cer-secret-output` on the façade or `secret-output` on the leaf
only when writing to a guarded destination. See the
[syntax and storage guide](https://github.com/valkyoth/brynja/blob/main/docs/x690.md).

## Read a known value

```rust
use brynja_encoding_cer::{BasicType, CerLimits, DecodeLimits};

let limits = DecodeLimits {
    framing: CerLimits { input_bytes: 3, depth: 0, nodes: 1, work: 4 },
    value_bytes: 1, work: 8,
};
let wire = [2, 1, 42];
let value = BasicType::Integer.decode_exact::<0>(&wire, limits, &mut [])?;
assert_eq!(value.integer()?, 42);
assert_eq!(value.encoded(), wire);
# Ok::<(), brynja_encoding_cer::DecodeError>(())
```

Choose a type or schema from the protocol, not the input:

- `Reader` and free `decode_exact` check framing only. Arbitrary tags do
  not select character sets or establish canonical values.
- `BasicType::decode_exact` checks one untagged value. Numeric projections
  can fail separately when a valid value exceeds a machine width.
- `schema::Schema` checks a complete document. Use `decode_exact` for a
  slice or `decoder`, `feed` and `finish` for chunks. Unknown open values
  need a binding; unknown fields are not silently accepted as canonical.
  Only use the document after success. This is not a CMS or certificate verifier.
- Use `children(parent)` to walk siblings in received order. Each step
  skips the entire subtree. Pass a child's `index()` to `children` to
  descend. Individual `child(parent, field)` calls may scan siblings.
- `choice()` selects the outer branch. For nested untagged alternatives,
  `choice_leaf()` identifies the leaf in declaration order. In
  `{{x, y}, z}`, `x` and `y` share branch 0 but have leaves 0 and 1.
  An explicit wrapper starts a separate selection for its child.

Schemas are closed: unknown extensions are not preserved. Enforce any
additional protocol constraints (integer ranges, string sizes or restricted
alphabets) before using a value. Keep the original received bytes when
the protocol authenticates them.

`Schema::named_bits(width)` adds a protocol limit: a set bit must have
an index below `width` (counting from zero). Naming bits in ASN.1 does
not itself impose this limit. Choose a bound that also allows any unnamed
positions your protocol accepts. The encoding omits trailing zero bits.

## Write a value

```rust
use brynja_encoding_cer::{BasicType, CerLimits, DecodeLimits, schema::Input};

let limits = DecodeLimits {
    framing: CerLimits { input_bytes: 4, depth: 0, nodes: 1, work: 5 },
    value_bytes: 2, work: 16,
};
let mut contents = [0; 2];
let input = Input::unsigned(&[0x90], &mut contents)?;
let mut stage = [0; 4];
let value = BasicType::Integer.prepare::<0>(input, limits, &mut stage, &mut [])?;
let mut output = [0; 4];
value.write_exact(&mut output)?;
assert_eq!(output, [2, 2, 0, 0x90]); // positive INTEGER, not -112
# Ok::<(), brynja_encoding_cer::EncodeError>(())
```

- Use `BasicType` or `Schema` for canonical output, including implicit tags.
  `raw::FramePlan` is only for non-universal outer framing. It does not
  validate primitive contents or the types, segmentation or order of children.
  Do not treat raw frames as canonical input for hashing or signing.
  `encoded_len` sizes storage; it does not
  establish validity. `prepare` builds in caller staging space and checks
  the result before `write_exact` copies it to a separate, exact destination.
- Supply complete child encodings bottom up. For a SET or SET OF of two
  or more children, provide an index per supplied child in `Workspace::order`.
  SET orders by the lowest possible tag, including untagged CHOICE.
  SET OF compares full encodings. Equal DEFAULTs are omitted.
- For public chunks use `Schema::encoder` with a known payload length,
  `feed` and `finish`. Plain octet and bit strings stream immediately
  without a payload buffer. Other scalars use caller scratch and make no
  sink calls until `finish` validates the complete value.
  `sequence_writer` takes ordered children one at a time. For collections
  needing sorting, prepare first, then use `write_to`. Sink output is
  provisional: **discard the message** on any error or interruption.
- The optional `secret-output` feature adds `brynja-core`. Use
  `schema::secret` for guarded binary structures, never the public writers
  or a sink. The exact destination and joined payload scratch are cleared
  on failure or unwind. On success the destination is cleared when its
  owner is dropped. This does not cover forgotten owners, aborts, registers
  or caller copies. Structure, lengths, ordering and timing must be public;
  this is not constant-time encoding.

## Budget and ownership

Set ceilings per document. Framing charges one unit per octet and per
element (including fragments), with `depth` no greater than the const
stack capacity. Typed work also charges field and tag probes, comparisons,
payload copying, validation and character replay. Zero means zero. Untagged
CHOICE depth is independently bounded by `schema::MAX_CHOICE_DEPTH`.

On small stacks, start with at most eight levels and measure on your target.
`Schema::traversal_storage::<8>()` reports 2,296 bytes on Linux x86-64
with Rust 1.90.0 and 1.100.1, versus 14,840 at 64 levels. The const
capacity sets the size, even if the runtime limit is lower. Allow extra
space for buffers, call frames, temporaries and character profiles.

Provide one `Slot` per logical node (including wrappers, not fragments).
Primitive payloads borrow the input. Supply scratch for the sum of fragmented
payload sizes, excluding BIT STRING count octets; an incremental decoder
also retains the original input in caller storage. Storage can change on
failure and is **not cleared** on success, error or drop. **Public data
only.** Do not use these readers for private keys or other secrets.

UTCTime carries only two year digits. Resolve the century according to
your protocol with `Temporal::utc_date` and reject `None`. For example,
February 29 of year 00 is valid with `utc_date(20)` but not `utc_date(19)`.
UTCTime rejects second 60. GeneralizedTime permits it at 23:59 on the last
day of a month. That is a syntax check, not confirmation of a leap second.
Apply the protocol's time policy before comparing instants.

Registered text requires an explicit type. Check `uses_agreement()` when
using an agreed profile. The default rejects IR 74 CEX. For GeneralString,
`Schema::general_string` accepts a profile with the six JAPAN/MARC controls
or, in this checkout, [all 52 assigned JIS C 6225:1979 commands](https://github.com/valkyoth/brynja/blob/main/docs/x690.md#japanese-control-extensions).
A 1,000-octet segment boundary does not reset a command or its operands.
The shared ASN.1 repertoire
uses the documented Unicode 4.0 assignment boundary. Validation does not
sanitize text: never send untrusted bytes directly to a terminal or use
rendered labels for identity checks.

## Hardware

The reader and writer use portable Rust. Neither requires SIMD, runtime
CPU detection or an operating system. The optional guarded writer uses
the same CER encoding rules.

See the [codec contracts and verification scope](https://github.com/valkyoth/brynja/tree/main/assurance/cer-foundation).
Project-owned interoperability checks are not independent certification.
