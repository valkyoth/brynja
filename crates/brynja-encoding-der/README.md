<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-der">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-der/src/lib.rs">API source</a>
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
> This standalone codec is unpublished. Existing applications can keep their `brynja_pki` imports.

This dependency-free, allocation-free `no_std` leaf owns the existing DER
reader. PKI re-exports these types; it does not implement a second parser.

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Definite-length DER framing, borrowed original encoding and explicit reader limits | ✅ | ❌ |
| Existing closed set of ASN.1 primitive readers and container checks | ✅ | ❌ |
| DER writer, complete schema validation, BER and certificate verification | ❌ | ❌ |

Supply all eight limits explicitly using `DerLimits::builder()`: input bytes,
depth, nodes, children, identifier octets, length octets, value bytes and work.
`Reader::<STACK>::next_event()` walks the input without recursive allocation.
Use `DerElement::encoded()` for the original header **and** contents.
Successfully framing a value is not proof its contents are canonical:
call the appropriate typed decoder and apply the schema separately. A SET
and a SET OF use the same universal tag but different ordering rules.

To check the crate and its API examples in the workspace:

```sh
cargo test --locked -p brynja-encoding-der
```

## Hardware

The reader is portable Rust. It requires no hardware acceleration or runtime CPU detection.
