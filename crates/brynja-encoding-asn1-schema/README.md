<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-encoding-asn1-schema">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-encoding-asn1-schema/src/lib.rs">API source</a>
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

# brynja-encoding-asn1-schema

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Internal development crate. Use a local path dependency; no façade switch or registry release yet.

Describe a set of ASN.1 types once, without choosing a wire format.
`Schema::check` links caller-supplied tables, resolves imported and
recursive types and determines their effective tags. It borrows public
metadata and uses no allocator, external dependencies or `std`.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Built-in and constructed type identities, names and linked modules | ✅ Implemented | ❌ Not independently verified |
| Tag defaults, component selection and bounded recursion checks | ✅ Implemented | ❌ Not independently verified |
| Values, constraints and information object binding | ❌ Not implemented | ❌ No |
| Source compiler and wire codec adapters | ❌ Not implemented | ❌ No |

## Use

The example describes a recursive list. Each node has a required INTEGER
and an optional next node. The optional edge lets a finite list end.
Automatic tagging assigns context tags 0 and 1 in declaration order.

```rust
use brynja_encoding_asn1_schema::*;

let home = ModuleId(1);
let modules = [Module {
    id: home, name: "Example", tags: TagDefault::Automatic, imports: &[],
}];
let int = TypeId(10);
let node = TypeId(20);
let fields = [
    Component { name: "item", ty: int, prefix: None, omittable: false },
    Component { name: "next", ty: node, prefix: None, omittable: true },
];
let types = [
    Definition { id: int, module: home, name: Name::Anonymous,
                 kind: Kind::Builtin(Builtin::Integer) },
    Definition { id: node, module: home, name: Name::Exported("Node"),
                 kind: Kind::Sequence(&fields) },
];
let limits = Limits {
    modules: 1, types: 2, imports: 0, components: 2, text_bytes: 32, work: 128,
};
let mut slots = [Slot::EMPTY; 2];
let schema = Schema::check(&modules, &types, &mut slots, limits)?;
assert_eq!(schema.component(node, 1).map(|(_, r)| r.outer),
           Some(Outer::Single(Tag::Context(1))));
# Ok::<(), Error>(())
```

## Input contract and costs

- Assign stable `u32` keys within one linked set. Sort modules and types
  by key, and each module's imports by type key. A cross-module link must
  be explicitly imported and the referenced definition exported.
- Supply normalized ASCII names (use `-` for hyphens), expanded component
  lists and numeric tag values up to `u64::MAX`. Put a textual component
  tag on `Component::prefix`; a tag on a referenced type does not disable
  automatic assignment. When expanding `COMPONENTS OF`, keep inherited
  tags on the referenced type (use an anonymous `Kind::Tagged` if needed).
  Only a tag written in the receiving list suppresses its automatic tags.
  An open field is not a value decoder.
- Supply one `Slot` per definition. Storage is
  `types.len() * size_of::<Slot>()` bytes plus a constant call stack.
  The work limit includes repeated passes, name comparisons and nested
  tag searches. Wide lists and long reference chains can take quadratic
  work. Use `usage()` on known inputs to size budgets, not as a portable
  constant across releases.
- Failure returns no schema. Scratch may have changed; the next check
  initializes the portion it needs. Success borrows the tables and slots.
  Lookups on unknown keys or positions return `None`.

This checks **structural** finite recursion before constraints. It does
not validate a module's source syntax, object sets, values or bytes.
Choose a [transfer syntax](https://github.com/valkyoth/brynja/blob/main/docs/x690.md)
separately. Existing DER, BER and CER callers need no changes.

## Hardware and SIMD

Portable only. No OS calls, hardware dispatch or cryptographic operations.

MIT OR Apache-2.0.
