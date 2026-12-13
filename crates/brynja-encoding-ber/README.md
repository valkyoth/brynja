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

Read one BER frame from a slice or a sequence of chunks, without allocation,
recursion, `std`, or third-party dependencies. This version checks structure,
not the ASN.1 type, its contents, a signature or a certificate.

| Capability | Implemented | Independently verified |
| --- | :---: | :---: |
| All four classes, low and high tags through `u64::MAX` | ✅ | ❌ |
| Short and long lengths (1–126 digits, including leading zeroes) fitting `usize` | ✅ | ❌ |
| Mixed definite and indefinite constructed values, exact terminator handling | ✅ | ❌ |
| Fragmented input, exact original byte ranges, explicit per-document ceilings | ✅ | ❌ |
| Typed or schema-aware decoding, including joining constructed strings | ❌ | ❌ |
| Encoding, streaming output and secret-output ownership | ❌ | ❌ |

## Read a single document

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

## Hardware

The reader uses portable Rust without SIMD or runtime CPU detection. Its
stack capacity is chosen by the caller, including on embedded targets.
On x86-64 Linux with Rust 1.100.1, the reader measured 208 bytes plus 72
bytes per slot (`Reader<64>`: 4,816 bytes). This is not a layout guarantee.
Check `core::mem::size_of::<Reader<64>>()` on your target. Lowering the
runtime depth does not shrink the reader. Allow extra space for calls and
temporaries, including construction and consuming `finish()`.
