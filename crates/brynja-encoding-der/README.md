<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-encoding-der">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-encoding-der">Docs.rs</a>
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

# brynja-encoding-der

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Use `brynja::pki` for the compatibility reader. Choose this standalone crate for full schema access, typed writing or opt-in guarded output.

This `no_std` crate reads and writes DER without heap allocation. Public codecs
share only the first-party `brynja-encoding-asn1` foundation by default.
BER and CER are separate crates and cannot relax DER. Select `secret-output` to use `brynja-core`
clearing owners. `brynja-pki` still re-exports the original reader types.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Definite-length DER framing, borrowed original encoding and explicit reader limits | ✅ | ❌ |
| Existing closed set of ASN.1 primitive readers and container checks | ✅ | ❌ |
| Known-length transactional framing writer for public data | ✅ | ❌ |
| Typed read/write: BOOLEAN, INTEGER, ENUMERATED, NULL, unnamed BIT STRING, OCTET STRING, OBJECT IDENTIFIER and RELATIVE-OID | ✅ | ❌ |
| Typed read/write: UTF8String, NumericString, PrintableString, IA5String, VisibleString, UniversalString, BMPString, UTCTime and GeneralizedTime | ✅ | ❌ |
| Exact REAL: base 2, base 10, signed zeros, infinities and NOT-A-NUMBER | ✅ | ❌ |
| DATE, TIME-OF-DAY and DATE-TIME: basic calendar years and local whole-second clock values | ✅ | ❌ |
| DURATION: canonical component encoding with exact final-unit precision | ✅ | ❌ |
| TIME notation: dates, clocks, date-times, intervals and recurrences | ✅ | ❌ |
| ObjectDescriptor, GraphicString, GeneralString, TeletexString and VideotexString: registered G0/G1 graphics and type-specific control profiles (not a general terminal emulator) | ✅ | ❌ |
| OID-IRI and RELATIVE-OID-IRI: typed lexical read/write in the pinned character repertoire | ✅ | ❌ |
| Schema-aware reading and writing of constructed values | ✅ | ❌ |
| Opt-in typed DER output for secret-bearing structures | ✅ | ❌ |
| BER and certificate verification | ❌ | ❌ |

```sh
cargo add brynja-encoding-der --no-default-features
```

## Encode and read an INTEGER

The writer adds the sign octet needed for positive 128. The reader accepts
the canonical representation only. Set explicit resource limits before use.

```rust
use brynja_encoding_der::{BasicType, BasicValue, DerLimits};
# fn example() -> Result<(), &'static str> {
let limits = DerLimits::builder().input_bytes(16).map_err(|_| "limit")?
    .depth(1).map_err(|_| "limit")?.nodes(1).map_err(|_| "limit")?
    .children(1).map_err(|_| "limit")?.identifier_octets(1).map_err(|_| "limit")?
    .length_octets(1).map_err(|_| "limit")?.value_bytes(14).map_err(|_| "limit")?
    .work(16).map_err(|_| "limit")?.build().map_err(|_| "limit")?;
// Construction may explicitly normalize; decoding never does.
let value = BasicValue::normalize_integer(&[0, 0, 0x80], 3).map_err(|_| "integer")?;
let mut wire = [0; 4];
value.plan::<1>(limits).map_err(|_| "plan")?.write_exact(&mut wire).map_err(|_| "write")?;
assert_eq!(wire, [2, 2, 0, 0x80]);
let read = BasicType::Integer.decode_exact::<1>(&wire, limits).map_err(|_| "decode")?;
assert_eq!(read.contents(), &[0, 0x80]);
# Ok(()) }
# assert_eq!(example(), Ok(()));
```

## Implementation details

| Area | Implemented | Scope |
| --- | :---: | --- |
| SEQUENCE and SET | ✅ | Required, OPTIONAL and DEFAULT fields. SET orders components by the selected tag. |
| SEQUENCE OF and SET OF | ✅ | Item counts and types. SET OF sorts complete child encodings. |
| CHOICE and tagging | ✅ | Declared alternatives, explicit wrappers, implicit tags and caller-bound open types. |
| Named BIT STRING and ENUMERATED | ✅ | Shortest bit encoding with a size bound, or membership in a declared list of integers. |
| Structured universal types | ✅ | EXTERNAL, INSTANCE OF, EMBEDDED PDV and CHARACTER STRING. Transfer bytes stay opaque unless a schema is supplied. |
| Registered strings | ✅ | Each field opts into its own types and agreements. No automatic fallback. |
| Japanese JAPAN/MARC controls | ✅ | By agreement only: six IR 74 CEX commands, `1C 4E` through `1C 53`, with JIS X 0208:1990 active. |
| Full Japanese JIS C 6225:1979 CEX command and operand table | ✅ | By agreement only: `with_jis_c6225_cex()` validates all 52 assigned commands. The default profile rejects all CEX commands. |
| Secret output | ✅ | Exact-size guarded output for binary schemas. Tags, shape and lengths must be public. |
| Private-key container formats | ❌ | No PKCS #8, SEC1 or PKCS #1 key import or export. |

## Which API should I use?

- **One primitive:** choose a `BasicType` and call `decode_exact`. To write,
  use `from_contents`, `plan` and `write_exact`. Wire decoding never normalizes.
- **OID dispatch:** `BasicType` checks the canonical base-128 encoding and
  preserves wide groups as octets. For numeric arcs, validate again with
  `ObjectIdentifier::decode` (also re-exported by PKI): each encoded group,
  including the packed first pair, must fit in `u64`.
- **A structured document:** declare the allowed fields with `schema::Schema`.
  Use `decode_exact` to validate one document, or `prepare` to build it in
  scratch space. `Document::write_exact` leaves the destination unchanged on error.
  For signed data, use the original bytes from `Node::element().encoded()`.
- **Framing only:** use `Reader` for events and `DerFramePlan` for one known-length
  frame. Framing alone does not validate field values or make a document ready to sign.
- **Secret output:** enable `secret-output` and use `schema::secret::Destination`.
  This clears the exact slice even on failure. Do not pass private values to
  `Schema::prepare` or `Document::write_exact`; their buffers are public.
  Clearing does not make encoding constant-time. DEFAULT comparisons, SET OF
  ordering, exact contents and enumerated membership can depend on values.

**Validation is not display sanitization.** Never send raw contents to a terminal.
Validate text with the profile that will consume it. A successful decode does
not verify a signature, a certificate or an identity.

See the [encoding reference](https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-der/REFERENCE.md)
for limits, examples, character repertoires, Japanese CEX, time profiles and compatibility differences.

To check the crate and its API examples in the workspace:

```sh
cargo test --locked -p brynja-encoding-der
```

## Hardware

The reader and writer are portable Rust. Neither requires hardware acceleration or runtime CPU detection.
