# v0.32.2 — Fixed-limb modular exponentiation (in development)

The unpublished `brynja-math-fixed` crate can raise a context-bound residue
to a public `u32` or a public integer of the context's full storage width.
Both paths scan every two-bit window, including leading zeros. The accumulator
starts at encoded one; each window squares twice and multiplies by the
selected power. Selection visits all four entries. Exponent zero returns
one even for a zero base. A foreign base or destination is rejected before
the destination is written. There is no new façade feature or registry release.

Run `python3 scripts/cryptography/check-fixed-limb.py` for release tests
on both supported Rust versions and Cortex-M compile checks. The exponent
tests exercise 2048, 3072 and 4096 bits, zero and maximum short exponents,
high and low bits across a wide exponent, full-capacity reduction, and
failure atomicity. The reference uses ordinary 64-bit modular products
and right-to-left single-bit exponentiation, not Montgomery windows.

The same tests compare dense full-width inputs with checked-in Python
known answers. To reproduce the three rows of `tests/data/public-powers.hex`:

```python
for n in (256, 384, 512):
    def number(a, b):
        return int.from_bytes(bytes((a*i+b) % 256 for i in range(n)), "big")
    result = pow(number(29, 81), number(73, 137), (1 << (8*n)) - 59)
    print(result.to_bytes(n, "big").hex())
```

The Kani harness `selection_overwrites_a_limb` checks selection for four
arbitrary one-limb entries, a valid digit and arbitrary initial output.
It is not a proof of full-width exponentiation or its timing.

### Public RSA component bounds

`ctx.meets_rsa_public_bounds(&e)` checks that the already-odd modulus has
exactly 2048, 3072 or 4096 significant bits (matching its storage type)
and that the public exponent is odd and satisfies `3 <= e < n`. This is
only a bounds check: it does not verify the distinct prime factors or
coprimality required by [RFC 8017 §3.1](../rfc/rfc8017.txt), construct a key,
or enforce a protocol's choice of exponent. For example, a protocol can
require 65537 while the arithmetic still works for other public exponents.

### Packaged evidence

The [external consumer](../assurance/fixed-limb/consumer/src/lib.rs) uses
only the math crate's public API. The fixed-limb check now builds actual
Cargo archives for the math leaf and core, unpacks them, and runs the
consumer offline with an empty Cargo home and exact manifest-path checks.
It executes the consumer's own success and unchanged-on-error test and
replays the three-width exponent and bounds tests from the math archive.
Both Rust endpoints also compile the consumer library for Cortex-M.
No crate is uploaded. Run just this part with
`python3 scripts/cryptography/check-fixed-limb-package.py`.

### Secret-exponent development path

The unpublished leaf's default-off `secret-exponent` feature adds
`pow_secret_be`. The context and base are public. Only lengths and
context identity are checked before the output guard takes ownership;
neither an error nor the number of windows depends on the exponent bytes.
Every factor in the power loop is canonical, so its product is below
`m² < mR`. Decoding has a zero high half. Those facts let this path use
the bounded Montgomery reducer without executing public debug assertions
on intermediate values. The public wide reducer retains its checks.

The exponent is borrowed, not cleared by the crate. The ordinary big-endian
result is held in a caller-backed clearing guard rather than an exportable
public residue. Tests cover width and context rejection before mutation,
zero and one exponents, dense Python known answers at all three widths,
explicit clear, drop, and unwinding within the window loop. Both endpoint
archive consumers run ten tests and check that the method compiles only
with the opt-in. The existing nine bounded Kani harnesses pass; they do
not prove end-to-end secrecy.

**One linked observation, not qualification:** on Linux x86-64, Rust
1.100.0, the release `secret_power` test ELF (SHA-256
`da05e09b6256e1f4a3b932145681280a415b893e57913ec23810861061a1c2c0`)
used four successive 96-limb scans in the 3072-bit owner's table selection.
The four table loads used fixed base offsets and a public limb counter;
the digit supplied comparison masks, not a lookup index. The binary also
stored the two-bit digit in a stack slot. Clearing the named integers and
output guard does **not** establish erasure of that spill or registers.

The remaining milestone work is review of the complete linked paths at
the supported endpoints and native platform execution. These initial
functional and compile checks do not qualify timing. No façade exposure,
blinding, private CRT modulus, RSA private operation or publication.
