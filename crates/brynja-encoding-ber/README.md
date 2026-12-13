<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-ber">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-ber/src/lib.rs">API source</a>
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
> This standalone crate is unpublished. Choose it explicitly for BER. For strict DER, use
> [brynja-encoding-der](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der).

Decode public BER bytes without allocation, recursion, `std` or third-party
dependencies. Choose **framing** to find boundaries, **BasicType** to check
one known value, or **Schema** to validate a document. The application
chooses the type. Nothing here verifies a signature or certificate.

| Capability | Implemented | Independently verified |
| --- | :---: | :---: |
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
| Full Japanese JIS C 6225:1979 CEX command and operand table | ❌ | ❌ |
| Encoding, streaming output and secret-output ownership | ❌ | ❌ |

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
Validation is not display sanitization. Never send raw contents to a terminal.

| Schema choice | What happens on input |
| --- | --- |
| `sequence`, `set`, `choice` | Closed by default. Reject unlisted fields and alternatives. |
| `sequence_extensible`, `set_extensible` | Require disjoint known tags. Only the root may have required fields. Use `Field::optional` or `Field::defaulted` for additions so older senders can omit them. Check version-specific requirements after decoding. Unknown trailing SEQUENCE fields or distinct unknown SET fields remain opaque. |
| `choice_extensible` | An unknown tag yields an opaque node without a choice index. A malformed known alternative still fails. |
| `opaque` | Retain exactly one framed TLV. Nested framing is checked, but contents are **not** type-checked. Inspect `is_opaque()` and `encoded()`; apply protocol policy before using it. |
| `bind_open_table` | Select a required, optional or absent value from the first child's validated integer, enumeration or OID contents. Duplicate keys and unknown selectors fail. |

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

The reader uses portable Rust without SIMD or runtime CPU detection. Its
stack capacity is chosen by the caller, including on embedded targets.
On x86-64 Linux with Rust 1.100.1, the reader measured 208 bytes plus 72
bytes per slot (`Reader<64>`: 4,816 bytes). This is not a layout guarantee.
Check `core::mem::size_of::<Reader<64>>()` on your target. Lowering the
runtime depth does not shrink the reader. Allow extra space for calls and
temporaries, including construction and consuming `finish()`.
