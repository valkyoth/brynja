<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-pki">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-pki">Docs.rs</a>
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

# brynja-pki

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Use `brynja::pki` through the façade, or this crate directly for bounded ASN.1/DER operations. Parsing a value does not validate a certificate.

`brynja-pki` lets you walk a DER document and decode individual ASN.1
values, such as an object identifier or a time. It borrows the input and
requires neither allocation nor `std`. Its reader, value types and errors
are re-exports from `brynja-encoding-der`.

It does not yet parse a complete X.509 certificate or decide whether to
trust one. That is why `IMPLEMENTED` is `false` even though the reader and
value decoders are available.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Bounded, non-recursive DER framing reader | ✅ Implemented | ❌ No |
| Admitted ASN.1 primitive and canonical container values | ✅ Implemented | ❌ No |
| General DER writing and schema-driven decoding | ❌ Not exposed here; use [`brynja-encoding-der`](https://docs.rs/brynja-encoding-der) | ❌ No |
| X.509, certificate paths, revocation and signature verification | ❌ Not implemented | ❌ No |

There is no named independent review or FIPS 140-3 validation.

## Use

Choose the API that matches your protocol:

| Task | API |
| --- | --- |
| Read DER frames and selected ASN.1 values | `brynja::pki` (no feature required) or `brynja_pki` directly |
| Write DER or decode it against a schema | [`brynja-encoding-der`](https://docs.rs/brynja-encoding-der) directly |
| Read and write BER | `brynja::ber` (feature `ber`) or [`brynja-encoding-ber`](https://docs.rs/brynja-encoding-ber) |
| Read and write CER | `brynja::cer` (feature `cer`) or [`brynja-encoding-cer`](https://docs.rs/brynja-encoding-cer) |

The codecs share [ASN.1 building blocks](https://docs.rs/brynja-encoding-asn1).
Enabling BER or CER does not change what the PKI reader accepts. Use the
[encoding rules required by your protocol](https://github.com/valkyoth/brynja/blob/main/docs/x690.md);
do not retry rejected DER as BER.

### Read an object identifier

If you already use `brynja`, import the example types from `brynja::pki`.
For the standalone crate used below:

```sh
cargo add brynja-pki --no-default-features
```

For an unpublished candidate or matching local checkout instead:

```sh
cargo add brynja-pki --path /path/to/brynja/crates/brynja-pki --no-default-features
```

```rust
use brynja_pki::{DerEvent, DerLimits, ObjectIdentifier, Reader};

let limits = DerLimits::builder()
    .input_bytes(4096).unwrap()
    .depth(8).unwrap()
    .nodes(64).unwrap()
    .children(32).unwrap()
    .identifier_octets(10).unwrap()
    .length_octets(9).unwrap()
    .value_bytes(2048).unwrap()
    .work(16384).unwrap()
    .build().unwrap();
let input = [0x06, 0x03, 0x55, 0x04, 0x03]; // OBJECT IDENTIFIER 2.5.4.3
let mut reader = Reader::<8>::new(&input, limits).unwrap();
let Some(DerEvent::Primitive(value)) = reader.next_event().unwrap() else {
    panic!("expected primitive");
};
let oid = ObjectIdentifier::decode(value).unwrap();
assert!(oid.arcs().eq([2_u64, 5, 4, 3]));
assert!(reader.next_event().unwrap().is_none());
```

The reader checks the framing. `ObjectIdentifier::decode` checks the type
and contents. The final `next_event` checks that nothing follows the OID.
None of these steps establishes that the OID belongs in a particular field.

## What the reader checks

Named limits bound input, nesting, nodes, children, identifiers, lengths, values
and total work. The const stack capacity bounds traversal memory. Truncation,
overflow, indefinite/non-minimal lengths, invalid tags, parent escape and
exhaustion fail without advancing the reader.

Canonical value support covers BOOLEAN, INTEGER, BIT/OCTET STRING, OBJECT
IDENTIFIER, selected character strings, UTCTime and GeneralizedTime.
For constructed values, `CanonicalSequence` checks nested framing. SET and
SET OF share a tag, so the schema must tell you which check to use:
`CanonicalSet` checks component tag order, while `CanonicalSetOf` checks
the order of encoded elements. These checks do not validate each child's
type, required fields or omission of DEFAULT values.

## Hardware and SIMD

None. Decoding does not invoke hash/signature kernels or access the OS.
Successful DER parsing does not establish trust, certificate validity,
authorization or authenticity.

[PKI roadmap](https://github.com/valkyoth/brynja/blob/main/docs/RELEASE_PLAN.md).
MIT OR Apache-2.0.
