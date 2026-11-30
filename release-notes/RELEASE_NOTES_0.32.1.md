# v0.32.1 — Fixed-limb multiplication and Montgomery arithmetic (in development)

The unpublished math leaf now produces both halves of a 2048-, 3072- or
4096-bit product or square. A Montgomery context owns a public odd modulus
`m > 1`, its negative low-word inverse, and `R² mod m`, where `R = 2^BITS`.
It encodes and decodes canonical residues, computes `ab/R mod m`, and
reduces `0 <= T < mR`. This does not validate RSA keys, implement modular
exponentiation or change the public façade. There is no registry publication.

Schoolbook rows use a 64-bit multiply-accumulate; reduction cancels one
low word per row. The carry visits the entire remaining width. The quotient
is below twice the modulus, so one masked subtraction suffices, including
when the quotient needs an extra bit. Admission errors disclose public
range checks and occur before output is written. Using a residue with the
wrong context is a caller error, not something its integer type detects.
Owned temporary integers use the existing clearing Drop. This is not a
claim about target timing, compiler copies, registers, or private operands.

## Replay

```sh
python3 scripts/cryptography/check-fixed-limb.py
cargo kani -p brynja-math-fixed
```

The host suite compares exact products and squares against a base-256
oracle. A bit-at-a-time division oracle checks conversions, multiplication,
and the independent congruence and canonical range of wide reduction at
all three widths, including `T = mR - 1`. Fixed answers for `m = R-59`
also check the encoded product 354 and decoded product 6 without the oracle.
Cases include tiny and dense moduli, maximal carries, leading zeros, and
unchanged output after each rejected operation.
The endpoint script runs the release tests on Rust 1.90.0 and 1.100.0 and
builds the library for bare-metal Cortex-M. All six crate Kani harnesses
passed. Two new proofs cover arbitrary 32-bit multiply-accumulate and the
bounded one-limb final subtraction. A third exercises the production reducer
for `m = 2^32-1`, every admissible high word and the bottom/top 256 low
words. An exploratory version with unrestricted low words was stopped after
more than three minutes of solver time; it is not counted as a pass. None
of these is a proof of the complete production-width reduction loop.

The three Montgomery width tests also passed under QEMU on Linux ARM64
(musl) and RV64 (GNU) with both Rust endpoints. Apple Silicon and Windows
x64 MSVC test targets were compile-checked at both endpoints, not executed.
Native platform evidence for v0.32.0 does not cover the new code. The
remaining native runs and release review are not claimed here.
