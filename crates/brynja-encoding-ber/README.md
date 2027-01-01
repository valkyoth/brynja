<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-encoding-ber">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-encoding-ber">Docs.rs</a>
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

# brynja-encoding-ber

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Enable `ber` on `brynja` for `brynja::ber`, or use this standalone crate. For strict DER, use
> [brynja-encoding-der](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der).

Read and write BER without allocation, recursion, `std` or third-party
dependencies. Choose **framing** to work with boundaries, **BasicType** to
check one known value, or **Schema** to check a whole document. You choose
the type. Nothing here verifies a signature or certificate.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| All four classes, low and high tags through `u64::MAX` | ✅ | ❌ |
| Short and long lengths (1–126 digits, including leading zeroes) fitting `usize` | ✅ | ❌ |
| Mixed definite and indefinite constructed values, exact terminator handling | ✅ | ❌ |
| Fragmented input, exact original byte ranges, explicit per-document ceilings | ✅ | ❌ |
| BOOLEAN, INTEGER, ENUMERATED, REAL, NULL, OIDs and IRIs | ✅ | ❌ |
| Primitive and nested constructed bit, octet and character strings | ✅ | ❌ |
| Time types, dates, durations and intervals | ✅ | ❌ |
| SEQUENCE, SET, OF, CHOICE, tagging, OPTIONAL and DEFAULT | ✅ | ❌ |
| Bound open fields, EXTERNAL, INSTANCE OF, EMBEDDED PDV and CHARACTER STRING | ✅ | ❌ |
| Six optional JAPAN/MARC IR 74 CEX commands | ✅ | ❌ |
| Full Japanese JIS C 6225:1979 CEX command and operand table | ✅ | ❌ |
| Exact-buffer encoding, typed staging and mixed definite/indefinite output | ✅ | ❌ |
| Public streaming with short writes and terminal failures | ✅ | ❌ |
| Guarded binary output with the opt-in `secret-output` feature | ✅ | ❌ |

## Imports

Choose **one** route. The façade leaves BER off by default.

```sh
cargo add brynja --no-default-features --features ber
# Or, for the smallest dependency graph:
cargo add brynja-encoding-ber --no-default-features
```

With the façade, use `use brynja::ber as brynja_encoding_ber;` for the
examples below. For guarded output select `ber-secret-output` instead;
it includes `ber` and exposes the region owners through `brynja::core`.
Use `secret-output` on the leaf and the matching `brynja-core` for direct
guarded examples. Cargo features are additive. Keep input public even
when another dependency opts into guarded output.

## Write a value

| What you need | Entry point | Completion |
| --- | --- | --- |
| Raw public framing | `BerFramePlan::measure` | `write_exact` checks boundaries, **not** the type |
| Checked public bytes | `Schema::prepare` | Borrow `Document::encoded()` or commit with `write_exact` |
| Public streaming, no retention | `StreamWriter::new` | `finish()` checks framing only |
| Public streaming, typed | `Schema::encoder` | `finish()` checks the schema with caller-retained bytes |
| Private binary structures | `schema::secret::Destination` | `encode` returns a clearing owner, never a public document |

This example writes an OCTET STRING before its total length is known.
The sink receives a header, two fragments, and a final end marker.

```rust
use brynja_encoding_ber::{BerLength, BerLimits, TagClass};
use brynja_encoding_ber::{schema::Segment, stream::StreamWriter};

let limits = BerLimits { input_bytes: 32, depth: 1, nodes: 3, work: 35 };
let mut bytes = Vec::new(); // example sink only; the codec does not allocate
let mut sink = |part: &[u8]| { bytes.extend_from_slice(part); part.len() };
let mut writer = StreamWriter::<1>::new(&mut sink, limits)?;
writer.begin(TagClass::Universal, 4, BerLength::Indefinite)?;
writer.chunk(Segment::Octets(b"ab"))?;
writer.chunk(Segment::Octets(b"c"))?;
writer.end()?;
assert_eq!(writer.finish()?, 11);
assert_eq!(bytes, b"\x24\x80\x04\x02ab\x04\x01c\0\0");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Short positive writes are retried. Return zero for failure. **Discard the
entire message** after a failure, cancellation or unwind, even if the
prefix looks complete. `StreamError::written` counts acknowledged bytes;
the writer cannot withdraw bytes already delivered. Always close each
open element explicitly and finish exactly once.
The typed writer checks bytes as it goes. For example, a missing required
field can cause `end()` to fail **after** the sink has received the sequence
header. Even successful writes are provisional until `finish()` succeeds.

For staged output, `Schema::encoded_len` sizes storage, not validity.
Pass `Input::Primitive` transfer octets or use `Input::signed`, `unsigned`,
`bits`, `oid`, `relative_oid`, `boolean` or `Real::encode`. Supply complete
child encodings to `Input::Children`, with declaration indices for fields,
or one alternative to `Input::Selected`. Use `Input::Segments` to split
strings. `prepare` checks the aggregate and may modify its work areas on
failure. The final exact destination is separate and unchanged on error.

The usual definite length is shortest. `LengthForm::Long(n)` selects an
explicit width where offered. Only constructed values can be indefinite.
SET order, supplied defaults, nonzero BOOLEAN octets and unused low bits
are preserved. This is not a canonicalizer.

### Private output

`secret-output` adds only the optional `brynja-core` dependency. Use
`schema::secret::Input` and an exact nonempty `Destination` for binary
leaves (BOOLEAN, INTEGER, ENUMERATED, BIT/OCTET STRING, NULL and numeric
OIDs) and structures composed from them. Text, REAL, opaque values and
unknown additions are not supported on this route. Drop clears the output;
`into_region()` transfers that duty. Joined-string scratch is cleared on
entry and exit, including recoverable unwind. The source remains yours.
See the [ownership example](https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-ber/src/schema/secret.rs).

For private INTEGER contents, pass a borrowed core region to
`schema::secret::Input::signed_into` (two's complement) or `unsigned_into`
(magnitude). Supply the input width in workspace bytes, plus one byte for
unsigned inputs. Pass the returned clearing owner by reference to
`Input::Primitive`. Leading sign or zero octets affect normalization;
timing and length can reveal the minimal INTEGER width. Named-bit checks
scan trailing zeroes, so timing and validation can reveal the position of
the last set bit. Use a fixed-width OCTET STRING instead only if your
protocol defines one. Do not pad a minimal INTEGER with redundant bytes.

Exact constraints compare every byte of equal-length values. Unlike the
public writer, the guarded writer charges for the whole ENUMERATED list,
including every same-length comparison. A work budget sufficient for an
early public match may therefore be too small for guarded output.

**Size the guarded stack for your target.** The compile-time limit of 256
nodes is a ceiling, not a recommended setting. On x86-64 Linux with Rust
1.90.0 and 1.100.1, `size_of` measured 160 bytes per `schema::Slot`, 32 per
`schema::Child` and 24 per `schema::Segment`. At `NODES = 256`, the slot and
child arrays alone total **48 KiB**. The segment array is used on a different
branch. This is a storage estimate, not a bound on the compiled stack frame.
Allow for reader depth, locals and compiler temporaries. Use the smallest
sufficient capacities and check the target stack, especially on embedded
systems. Stack overflow can abort without running clearing guards.

This is not a private decoder or a constant-time guarantee. Structure,
lengths, segmentation, validation results and timing must be public.
Clearing does not cover caller copies, forgotten owners, registers,
compiler spills, aborts or power loss.

## Decode a value

```rust
use brynja_encoding_ber::{BasicType, BerLimits, DecodeLimits};

let limits = DecodeLimits {
    framing: BerLimits { input_bytes: 32, depth: 2, nodes: 4, work: 36 },
    value_bytes: 8, work: 64,
};
// Indefinite OCTET STRING containing two fragments.
let wire = b"\x24\x80\x04\x01A\x04\x01B\0\0";
let mut joined = [0; 2];
let value = BasicType::OctetString.decode_exact::<2>(wire, limits, &mut joined)?;
assert_eq!(value.payload(), b"AB");
assert_eq!(value.encoded(), wire);
# Ok::<(), brynja_encoding_ber::DecodeError>(())
```

The same logical value can have multiple BER encodings. Keep the original
bytes when a protocol requires them. Use the strict DER codec if the protocol
requires canonical DER; never retry a DER failure as BER.

## Read a single frame

```rust
use brynja_encoding_ber::{BerLimits, Reader};

let limits = BerLimits { input_bytes: 8, depth: 1, nodes: 2, work: 10 };
let wire = [0x30, 0x80, 4, 2, 0, 0, 0, 0];
let mut reader = Reader::<1>::new(limits)?;
reader.feed(&wire[..7])?; // first byte of the terminator
reader.feed(&wire[7..])?;
let root = reader.finish()?;
assert_eq!(root.encoded(), 0..8);
assert_eq!(root.contents(), 2..6); // includes the child's two zero data bytes
# Ok::<(), brynja_encoding_ber::BerError>(())
```

For contiguous input, `decode_exact::<STACK>(wire, limits)` checks the whole
slice. For events, call `next_event(&mut chunk)` until it returns `Ok(None)`
on **every** chunk. Retain the original bytes if you need the exact encoding.
Events are provisional until `finish()` succeeds. Never treat a completed
child or an unconsumed suffix as an accepted document.

Even a complete frame can be invalid for its type. For example, `21 00`
frames an empty constructed value, but BOOLEAN must be primitive.
Framing also does not reject unassigned universal tags.

| Limit | Charge |
| --- | --- |
| `input_bytes` | All octets including headers and terminators |
| `depth` | Simultaneously open constructed values; bounded by `STACK` |
| `nodes` | Each value, including the root; no charge for a terminator |
| `work` | Octets plus nodes, cumulative across chunks |

Use a small `STACK` appropriate to your thread or embedded target. Zero
depth permits a primitive root. A declared payload must fit before descent.
`Incomplete` means more bytes were needed at end of input. A limit error is
not a judgment about syntax. Errors end this reader; bound retries separately.
No BER operation enables a permissive mode in DER.

## Decode a schema

Build trusted descriptors once. For example, a `Schema::set` associates
each field with its declared index, independent of wire order. A missing
DEFAULT has no encoded node. Use the field's `default_encoding()` if needed.
Choose CHOICE arms, historical repertoires and open-type bindings explicitly.
For GeneralString, the default rejects IR 74 CEX. Pass an agreed
`GeneralStringProfile` to `Schema::general_string`: `with_japan_marc_cex()`
permits six commands with IR 168, while the development checkout adds
[`with_jis_c6225_cex()`](https://github.com/valkyoth/brynja/blob/main/docs/x690.md#japanese-control-extensions)
for all 52 assigned controls. The choice applies to the complete string,
not to each BER fragment. It does not interpret display operations.
Validation is not display sanitization. Never send raw contents to a terminal.
For protocols, reject or explicitly handle `is_opaque()` before dispatch.
An unknown CHOICE arm has no validated alternative. A discriminator table
binds only fields in the **same SEQUENCE**. Enforce relationships between
different records, versions or layers in the application.

| Schema choice | What happens on input |
| --- | --- |
| `sequence`, `set`, `choice` | Closed by default. Reject unlisted fields and alternatives. |
| `sequence_extensible`, `set_extensible` | Require disjoint known tags. Only the root may have required fields. Use `Field::optional` or `Field::defaulted` for additions so older senders can omit them. Check version-specific requirements after decoding. Unknown trailing SEQUENCE fields or distinct unknown SET fields remain opaque. |
| `choice_extensible` | An unknown tag yields an opaque node without a choice index. A malformed known alternative still fails. |
| `opaque` | Retain exactly one framed TLV. Nested framing is checked, but contents are **not** type-checked. Inspect `is_opaque()` and `encoded()`; apply protocol policy before using it. |
| `bind_open_table` | Select a required, optional or absent value from the first child's validated integer, enumeration or OID contents. Duplicate keys and unknown selectors fail. |

Use `Document::children(parent)` for the immediate children in received
order. It scans the document once; repeated `child(parent, field)`
lookups can cost quadratic time. Neither charges the decode work budget.
For a complete traversal use `node(i)` over `0..node_count()` in preorder.

For BIT STRING, `payload()` and `Bits::bytes()` preserve the final octet,
including any nonzero padding. To compare logical values, use `bits()`,
compare `len_bits()`, then compare `get(i)` for the meaningful positions.
For example, with five unused bits, both `a0` and `bf` represent `101`.
Keep the original encoding when a protocol authenticates wire bytes.

UTCTime carries only two year digits. Decoding checks the day against
2000–2099 without assigning a century. When your protocol supplies the
first two digits, call `Temporal::utc_date` to recheck the calendar:
`000229000000Z` gives February 29 with `utc_date(20)` but `None` with
`utc_date(19)`. The helper does not adjust the time zone.

GeneralizedTime excludes hour 24. UTCTime accepts either sign on a zero
offset (X.680 §47.3); GeneralizedTime follows ISO 8601 and rejects negative
zero. TIME intervals keep the same zone category at both ends: a numeric
offset may be inherited or changed, but not replaced by UTC notation `Z`.
Without a zone, second 60 is a syntax check, not a verified leap second.

| Storage or budget | How to size it |
| --- | --- |
| `Slot::EMPTY` array | One slot per semantic node, not per string fragment |
| Scratch bytes | Sum of joined payloads, excluding BIT STRING count octets; allow another payload for GeneralString ESC Fe conversion |
| Retained input | For `Schema::decoder`, room for the original document, including all headers and terminators |
| `DecodeLimits::value_bytes` | Maximum individual payload after assembly |
| `DecodeLimits::work` | Additional cumulative work for matching fields, joining fragments and checking values |

Use `Schema::decode_exact` for slices. With a decoder, call `feed` for each
chunk, then `finish` at the end of input. Only success returns a `Document`.
Storage may have changed on error; it is for **public data only**. Neither
entry point clears input, retained bytes, scratch or slots. Do not pass
unencrypted private keys (including PKCS #12 key bags). Callers own the
buffers and their cleanup on every exit. See the
[schema example](https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-ber/src/schema.rs)
and [coverage and limitations](https://github.com/valkyoth/brynja/blob/main/assurance/ber-foundation/README.md).

## Hardware

The codec uses portable Rust without SIMD or runtime CPU detection. Its
stack capacity is chosen by the caller, including on embedded targets.
On x86-64 Linux with Rust 1.100.1, the reader measured 208 bytes plus 72
bytes per slot (`Reader<64>`: 4,816 bytes). This is not a layout guarantee.
Check `core::mem::size_of::<Reader<64>>()` on your target. Lowering the
runtime depth does not shrink the reader. Allow extra space for calls and
temporaries, including construction and consuming `finish()`.
