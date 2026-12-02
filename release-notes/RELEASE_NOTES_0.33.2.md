# v0.33.2 — ECC complete-formula foundation acceptance (internally tagged)

This internal milestone packages arithmetic tests, not a production point type.
The [short-Weierstrass fixture](../crates/brynja-math-prime-field/tests/complete_formula.rs)
checks the [Renes–Costello–Batina projective addition law](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#addition-add-2015-rcb)
against a separate affine chord/tangent oracle. The oracle branches on infinity,
inverse pairs and doubling; the projective formula does not. Both operate only
on public toy inputs. The oracle uses a different group law calculation,
but shares the toy field operations; it is not an independent field backend.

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
An even-order negative control on y² = x³ + x over F₇ adds infinity to
the order-two point (0,0): the affine answer is (0,0), but the projective
formula returns the invalid triple (0:0:0). Field elements are constructed
canonically and only the two reviewed moduli can be instantiated.

The [Montgomery fixture](../crates/brynja-math-prime-field/tests/montgomery/mod.rs)
checks the differential addition and doubling step from [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748#section-5).
Unlike complete point addition, this step needs a known difference: the fixture
supplies the finite, nonzero u-coordinate of P−Q from a separate full-point
oracle. It checks both outputs, u(2P) and u(P+Q), at every independent nonzero
scale of P and Q. The u-line identifies P with −P; (0:1) is finite zero,
(1:0) is infinity, and (0:0) is invalid.

| Curve (B=1) | Points including infinity | Admitted, scaled steps |
| --- | ---: | ---: |
| v² = u³ + 3u² + u over F₇ | 12 | 4,320 |
| v² = u³ + 4u² + u over F₁₁ | 8 | 4,800 |

Pairs whose difference is infinity or has u=0 are tested for rejection, not
counted as successful steps. This is a contract for this test model, not an
input-rejection rule for X25519. For all 1,232 scaled pairs with finite u(P−Q)=0,
the unguarded formula still doubles P correctly, but its sum is (0:0), not
the identity. This is a raw intermediate, not a wire output. The fixture does not test a scalar ladder,
twist inputs, wire decoding, timing or protocol handling of all-zero output.

Reproduce the six tests with
`cargo test --locked -p brynja-math-prime-field --test complete_formula`.
`python3 scripts/cryptography/check-prime-field-package.py` also runs them from
the unpacked crate on the project's two compiler endpoints.

On Rust 1.100.1, three scratch builds changed one condition at a time: the
sign of the X output's cross term, rejection of (0:0:0), and normalization
by the inverse of Z. Both fields' tests failed in each mutated build.
For Montgomery, changing (A−2)/4 to (A+2)/4, omitting the known-difference
factor, or accepting a zero difference coordinate also failed both field tests.

### Platform evidence and handoff

The [platform record](../assurance/prime-field/v0.33.2-platforms.tsv) binds
each observed executable to its SHA-256. From the fixture sources at
`50917921`, all four named tests passed with none skipped on all ten builds:

| Target | Rust 1.90.0 and 1.100.1 | What ran |
| --- | --- | --- |
| Linux x86-64 | Pass | Native host |
| Linux AArch64 (musl) | Pass | QEMU user-mode, not a native ARM run |
| Linux RV64 (GNU) | Pass | QEMU user-mode, not a native RV64 run |
| macOS AArch64 | Pass | Built and run on Apple Silicon |
| Windows x64 (MSVC) | Pass | Ordinary processes in the dedicated host-CPU Brynja Windows VM; SMBIOS identity, VBS and Memory Integrity checked |

To replay a row, build `crates/brynja-math-prime-field/tests/complete_formula.rs`
with `rustc +<version> --edition=2024 --test -O --target <target>` and the
target's linker/SDK. Keep the module subdirectory from the same commit
alongside the test root (`montgomery/` in the revised fixture).
Run the resulting binary in the listed environment. These standalone fixture
runs do **not** link the field library; the separate packaged-consumer check
above covers archive contents and the existing public field API.

No shipped arithmetic, dependency, dispatch or secret-handling path changed.
The branchy affine oracle and exhaustive search are appropriate **only for
public test data**. The earlier field proofs are not curve proofs. A future
curve owner still needs its own parameter, representation, exceptional-input,
encoding, and secret-operation review. Native Linux ARM/RV64, timing and
fault-resistance claims are not inferred from emulation.

The [pentest disposition](../security/pentest/v0.33.2.md) records the
fixture-only follow-up. The ten historical platform digests above cover the
original four tests, not the revised six-test executables.
