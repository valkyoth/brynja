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

### Before admitting secret exponents

The public path is not a private-key API. Its REDC helper has debug
assertions on the high product and final carry; it explicitly exposes
a predicate computed from those inputs. For valid public inputs these are
invariants, not permission to expose secret-derived predicates. A secret
path must establish the bounds at its boundary or by construction without
such declassification in the kernel, including in debug builds.

The four-entry scan and clearing Drop for owned integers are a starting
point, not evidence about the compiled table accesses, copies, iterator
temporaries or register spills. The remaining work is a separately
reviewed secret-exponent path and cleanup contract, followed by linked-code
review and the supported platform runs. Private CRT moduli remain excluded;
the packaged host tests do not qualify timing.
