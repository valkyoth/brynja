<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-encoding-asn1">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-encoding-asn1">Docs.rs</a>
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

# brynja-encoding-asn1

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Use this dependency-free `no_std` foundation for shared ASN.1 contents only.
> For complete values choose [DER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der), [BER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-ber) or [CER](https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-cer).

DER, BER and CER share identifier parsing and reusable ASN.1 contents checks.
This crate has no framing policy, type dispatch, allocation, or `unsafe` code.
A successful lookup does **not** make a complete BER, CER or DER value.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Identifier class, constructed bit and checked base-128 high tags | ✅ | ❌ |
| Signed INTEGER minimality, binary OID groups and OID-IRI spelling | ✅ | ❌ |
| Character alphabets, scalar checks and transfer repertoires | ✅ | ❌ |
| ISO 2022 charts, multibyte pairs, combining marks and control operands | ✅ | ❌ |
| Registered control syntax and bounded IR 108 macro processing | ✅ | ❌ |
| Shared date, time, duration and interval syntax checks | ✅ | ❌ |
| Six JAPAN/MARC IR 74 CEX operands by agreement with IR 168 in GL | ✅ | ❌ |
| Full JIS C 6225:1979 CEX command and operand table | ✅ | ❌ |

## Contents, not frames

```sh
cargo add brynja-encoding-asn1 --no-default-features
```

```rust
use brynja_encoding_asn1::number::{minimal_integer, validate_groups_u64, validate_groups_unbounded};

assert!(minimal_integer(&[0, 0x80])); // +128 needs the leading zero
assert!(!minimal_integer(&[0, 0x7f]));
assert!(validate_groups_u64(&[42, 0x81, 1]).is_ok());
let wide = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0]; // 2^64
assert!(validate_groups_unbounded(&wide).is_ok());
assert!(validate_groups_u64(&wide).is_err());
```

Choose the ASN.1 type and enforce byte and work ceilings **before** calling
these routines. Validate a complete contents stream, not fragments in isolation.
For numeric OID dispatch, use `validate_groups_u64` for the whole OID,
including the packed first pair. The unbounded form checks syntax only.
Use `text::valid_transfer` for the supported transfer rules;
`scalars_only_legacy` preserves the older reader's narrower checks.
The restricted string transfer checks use the pinned ISO 10646:2003 assignments
(Unicode 4.0); scalar validity alone is a different check. ISO 2022 lookups do
not choose a register, authorize a shift or sanitize text for display.

This checkout adds the JIS C 6225:1979 (X 0207:1979) IR 74 command and
operand checks shared by DER, BER and CER. Select the agreement through
the [calling codec](https://github.com/valkyoth/brynja/blob/main/docs/x690.md#japanese-control-extensions).
The default rejects CEX. The six-command JAPAN/MARC agreement is separate.
Validation never executes commands, draws characters or expands repetitions.

The calling codec owns length rules, end-of-contents, schema and string
invocation policy. In particular, DER owns X.690 §11.4 restrictions and
canonical time spelling. BER framing uses only identifier logic. Typed BER
and DER share syntax checks, not permission to accept a particular encoding.
The hidden `__codec` module is a public implementation bridge between matched
crate versions, not a standalone decoder.

## Hardware

The validators and lookup tables use portable Rust. They require no SIMD
instructions, runtime CPU detection or operating system services.
