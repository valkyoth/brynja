# v0.33.2 — ECC complete-formula foundation acceptance (in development)

This internal milestone packages arithmetic tests, not a production point type.
The [short-Weierstrass fixture](../crates/brynja-math-prime-field/tests/complete_formula.rs)
checks the [Renes–Costello–Batina projective addition law](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#addition-add-2015-rcb)
against a separate affine chord/tangent oracle. The oracle branches on infinity,
inverse pairs and doubling; the projective formula does not. Both operate only
on public toy inputs. The fixture shares no production point arithmetic.

| Curve | Points including infinity | Valid projective representatives | Ordered pairs |
| --- | ---: | ---: | ---: |
| y² = x³ + 3 over F₇ | 13 | 78 | 6,084 |
| y² = x³ + 8x + 1 over F₁₁ | 17 | 170 | 28,900 |

Coordinates are ordinary homogeneous (X:Y:Z), not Jacobian. Every nonzero
common scale represents the same point. Infinity is (0:Y:0) with Y nonzero;
the all-zero triple and off-curve inputs are errors. The test checks every
triple over each field, independently scales **both** operands, and validates
the result before comparing its affine coordinates. Both curves are nonsingular
and have odd prime order. This does not claim a complete law for arbitrary
curve parameters, a general point decoder, subgroup validation, or constant time.

Reproduce the two tests with
`cargo test --locked -p brynja-math-prime-field --test complete_formula`.
`python3 scripts/cryptography/check-prime-field-package.py` also runs them from
the unpacked crate on the project's two compiler endpoints.

On Rust 1.100.1, three scratch builds changed one condition at a time: the
sign of the X output's cross term, rejection of (0:0:0), and normalization
by the inverse of Z. Both fields' tests failed in each mutated build.

Still open: document and test the separate coordinate assumptions needed by
the future Montgomery ladder, and finish the milestone evidence and platform
disposition. No X25519, signing, public façade feature or registry upload.
