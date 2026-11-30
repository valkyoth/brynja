<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-math-fixed">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-math-fixed/src/lib.rs">API source</a>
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

# brynja-math-fixed

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Internal development leaf. There is no façade feature or registry release for this arithmetic API.

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Fixed-width big-endian import/export, masked assignment and swap, comparison, wrapping add/subtract and logical shifts | ✅ Implemented | ❌ Not independently verified |
| Double-width multiplication and squaring; public-modulus Montgomery conversion, multiplication and reduction | ✅ Implemented | ❌ Not independently verified |
| Modular exponentiation and RSA key validation or operations | ❌ Not implemented here | ❌ No |

The three concrete widths (2048, 3072 and 4096 bits) are arithmetic storage
capacities, not an RSA key acceptance policy. Inputs must occupy exactly the
selected width, including leading zeros. Addition and subtraction report
carry and borrow separately from their wrapped results. Shift counts are public.
Use `RsaWidth::bytes()` or the integer type's `BYTES` for encoding sizes.
`from_be_bytes` is a convenience for public inputs: returning the integer
can leave a full-width copy behind. `assign_be_bytes` writes into an existing
owner and preserves its old value on a length error. Neither route is a
qualified private-key API. `conditional_assign` and `conditional_swap`
consume an opaque comparison or arithmetic decision without exposing it.
Owned limb storage is cleared on drop; caller buffers, registers, moves,
compiler spills and abnormal termination are outside that guarantee.

For example, `Montgomery2048::new(modulus)` accepts odd public moduli greater
than one, not just full-length or prime values. For ordinary residues below
that modulus, encode both with the same context, multiply, then decode.
Values are not tagged with their domain or modulus: do not mix contexts.
`reduce_wide(low, high, out)` requires `high < modulus` and computes
Montgomery reduction, **not** an ordinary remainder. A rejected operand
leaves the destination unchanged. Outputs require distinct mutable borrows;
inputs may be shared, including for a square. These APIs are for public data.

```sh
cargo test --locked -p brynja-math-fixed
```

## Hardware and SIMD

Portable `no_std` Rust only, with no allocation or CPU dispatch. Fixed-width
source loops are not target-specific timing evidence. Do not use this
development API as a private-key engine.
