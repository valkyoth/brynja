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

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Fixed-width big-endian import/export, masked assignment and swap, comparison, wrapping add/subtract and logical shifts | ✅ Implemented | ❌ Not independently verified |
| Double-width multiplication and squaring; public-modulus Montgomery conversion, multiplication and reduction | ✅ Implemented | ❌ Not independently verified |
| Modular exponentiation with a public 32-bit or full-width exponent | ✅ Implemented | ❌ Not independently verified |
| RSA public component bounds (modulus bit length and exponent range/parity only) | ✅ Implemented | ❌ Not independently verified |
| Full-width secret exponent, public base/modulus and clearing output (default-off development feature) | ✅ Implemented | ❌ Not timing-qualified or independently verified |
| RSA key validation or private-key operations | ❌ Not admitted | ❌ No |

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
`ctx.zero_residue()` creates a typed destination that borrows its context.
`encode` writes an ordinary integer into that encoded destination;
`multiply` takes two encoded inputs and an encoded destination; `decode`
writes an ordinary integer. A different context instance is rejected even
if it has the same modulus. Exporting encoded bytes does not decode them.
`reduce_wide(low, high, out)` requires `high < modulus` and computes
Montgomery reduction, **not** an ordinary remainder. A rejected operand
leaves the destination unchanged. Outputs require distinct mutable borrows;
inputs may be shared, including for a square. These APIs are for public data.

Use `ctx.pow_public_u32(&base, 65537, &mut out)` for a short public exponent,
or `ctx.pow_public_wide(&base, &exponent, &mut out)` for a full-width public
integer. Both return an encoded residue: call `ctx.decode` for an ordinary
integer. Exponent zero produces one, including for base zero. These methods
are arithmetic; they do not validate RSA exponents or keys.

If you need to screen public components, `ctx.meets_rsa_public_bounds(&e)`
requires a modulus with its top bit set and an odd exponent in `3 <= e < n`.
A true result does **not** validate an RSA key: there is no factorization,
coprimality or scheme check. It is not a FIPS key-generation or exponent-policy
check; for example, it intentionally accepts 3. Ordinary modular arithmetic does not require
this predicate to pass.

With the leaf's `secret-exponent` feature, `ctx.pow_secret_be(&base, exponent, output)`
borrows an exact-width big-endian exponent and returns a guard over the decoded,
big-endian result. Read it with `expose()`; dropping or clearing the guard
wipes the destination. Forgetting the guard skips its destructor: in that
case you must clear the destination yourself. You still own the exponent
and any copies you make.
A length or context error leaves the previous output unchanged. This path
is for review: it does not admit secret moduli, implement RSA blinding or
provide a target-wide constant-time guarantee.

```sh
cargo test --locked -p brynja-math-fixed
```

## Round-trip a fixed-width value

```rust
use brynja_math_fixed::Uint2048;

let mut encoded = [0; Uint2048::BYTES];
encoded[Uint2048::BYTES - 1] = 42;
let value = Uint2048::from_be_bytes(&encoded).expect("exact width");
let mut output = [0; Uint2048::BYTES];
value.write_be_bytes(&mut output).expect("exact width");
assert_eq!(output, encoded);
assert!(Uint2048::from_be_bytes(&[42]).is_err());
```

## Hardware and SIMD

Portable `no_std` Rust only, with no allocation or CPU dispatch. Fixed-width
source loops are not target-specific timing evidence. Do not use this
development API as a private-key engine.

Private CRT moduli and secret bases must not pass through the public
admission checks. See the [milestone record](https://github.com/valkyoth/brynja/blob/main/release-notes/RELEASE_NOTES_0.32.2.md)
for the limits of the secret-exponent tests and the remaining qualification work.
