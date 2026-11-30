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

Still open before milestone acceptance: secret-exponent admission and
cleanup review, RSA modulus/exponent policy bounds, packaged external
consumer checks, and evidence on the supported target matrix. Fixed work
in source is not a target-specific timing guarantee. Neither this API nor
the earlier Montgomery admission checks are approved for private RSA data.
