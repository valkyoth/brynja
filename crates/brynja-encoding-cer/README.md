<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-cer">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-cer/src/lib.rs">API source</a>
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
> Use `brynja` for supported façade features. CER is currently **unpublished**
> and available directly from this workspace only. A matching name prefix
> does not establish project ownership.

Read ASN.1 **Canonical Encoding Rules** (CER) in `no_std` Rust without
allocation. The reader checks the bytes actually received. It never retries
them as BER or converts them to DER. Use the separate
[BER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-ber)
or [DER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der)
codec when a protocol calls for those rules.

## What's implemented

| Capability | Implemented | Independently verified |
| --- | :---: | :---: |
| Exact and incremental framing, original offsets, explicit resource ceilings | ✅ | ❌ |
| Minimal primitive lengths, indefinite constructed forms and exact terminators | ✅ | ❌ |
| BOOLEAN, INTEGER, ENUMERATED, NULL, REAL, OIDs and IRIs | ✅ | ❌ |
| Bit, octet and restricted character strings, including 1,000-octet segmentation | ✅ | ❌ |
| Time types, dates, durations and intervals | ✅ | ❌ |
| SEQUENCE, SET, OF, nested CHOICE, tagging, OPTIONAL and DEFAULT | ✅ | ❌ |
| Bound open fields, EXTERNAL, INSTANCE OF, EMBEDDED PDV and CHARACTER STRING | ✅ | ❌ |
| Six optional JAPAN/MARC IR 74 CEX commands | ✅ | ❌ |
| Complete Japanese JIS C 6225:1979 CEX command and operand tables | ❌ | ❌ |
| CER writing and guarded output (planned for v0.35.1) | ❌ | ❌ |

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

Registered text requires an explicit type. Check `uses_agreement()` when
using an agreed profile. Other Japanese CEX commands remain unsupported
until the missing tables can be reviewed. The shared ASN.1 repertoire
uses the documented Unicode 4.0 assignment boundary. Validation does not
sanitize text: never send untrusted bytes directly to a terminal or use
rendered labels for identity checks.

See the [reader contracts and verification scope](https://github.com/valkyoth/brynja/tree/main/assurance/cer-foundation).
Joint DER/BER/CER acceptance is planned for v0.35.2. The next registry
checkpoint is v0.35.3; this reader milestone selects no uploads.
