<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://github.com/valkyoth/brynja/tree/main/crates/brynja-math-prime-field">Source (unpublished)</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/crates/brynja-math-prime-field/src/lib.rs">API source</a>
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

# brynja-math-prime-field

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Internal development leaf. There is no façade feature or registry release for this arithmetic API.

## Cryptography Verification Status

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Canonical little-endian Fp25519 import/export, add, subtract, multiply, square, wide reduction, equality and selection | ✅ Implemented | ❌ Not independently verified |
| Conditional negation and fixed-schedule inversion of public field elements | ✅ Implemented | ❌ Not independently verified |
| In-place batch inversion of nonzero public elements using caller workspace | ✅ Implemented | ❌ Not independently verified |
| Square root of a public field element, with canonical even root and nonsquare rejection | ✅ Implemented | ❌ Not independently verified |
| Public 25519 subgroup scalars: strict little-endian import and 512-bit reduction | ✅ Implemented | ❌ Not independently verified |
| Private-key handling, curve operations and key exchange | ❌ Not provided | ❌ No |

`Fp25519` fixes the prime to 2^255 − 19. The type cannot be constructed
with a caller-selected modulus. Its 32-byte decoder rejects the modulus,
larger inputs and high-bit aliases. Use `reduce_wide_le` when an actual
512-bit modular reduction is wanted. Neither operation is the X25519
wire decoder. This unpublished API is for arithmetic with public inputs.

`sqrt()` returns the root whose little-endian integer is even, not
necessarily the smaller root. Zero returns zero; a nonsquare returns
`None`. This does not decompress or validate a curve point.

`Fp25519::batch_invert(values, workspace)` needs exactly one workspace element
per value and no allocation. Empty batches succeed. A size mismatch leaves
both slices alone; a zero anywhere leaves all values unchanged. Once admitted,
the workspace is cleared on success, error or unwind.

`Scalar25519` uses the subgroup order L from [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1),
not the coordinate modulus. Use `Scalar25519::from_canonical_le` to validate
a 32-byte encoding: zero is valid, L is not. Use `Scalar25519::reduce_wide_le`
only when reduction is intended: a 64-byte encoding of L reduces to zero.
Neither operation clamps a private scalar or validates a signature.

The packaged [curve fixtures](https://github.com/valkyoth/brynja/blob/main/crates/brynja-math-prime-field/tests/complete_formula.rs) exercise formulas on
small public fields, not on production keys or on `Fp25519`. Run them with
`cargo test -p brynja-math-prime-field --test complete_formula`. They are not
exported as library operations.

```rust
use brynja_math_prime_field::Fp25519;

let one = Fp25519::one();
let two = one.add(&one);
assert!(two.square().ct_eq(&two.add(&two)).expose_public());
let half = two.invert().expect("two is nonzero modulo this prime");
assert!(two.multiply(&half).ct_eq(&one).expose_public());
assert!(Fp25519::zero().invert().is_none());
assert!(Fp25519::from_canonical_le(&Fp25519::MODULUS_LE).is_none());
```

## Hardware and SIMD

Portable, allocation-free `no_std` reference arithmetic only. Multiply
and wide reduction scan a fixed number of bits. There is no timing
qualification, SIMD dispatch, curve membership test or private-key API.
Drop clears the owner's bytes, not caller copies, registers or spills.
