# v0.32.1 — Fixed-limb multiplication and Montgomery arithmetic (internally tagged)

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
range checks and occur before output is written. Encoded residues and ordinary
integers are distinct types. Residues borrow the originating context and
operations reject a foreign input or destination before writing output.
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
builds the library for bare-metal Cortex-M. The initial six Kani harnesses
passed. Two proofs cover arbitrary 32-bit multiply-accumulate and the
bounded one-limb final subtraction. A third exercises the production reducer
for `m = 2^32-1`, every admissible high word and the bottom/top 256 low
words. An exploratory version with unrestricted low words was stopped after
more than three minutes of solver time; it is not counted as a pass. None
of these is a proof of the complete production-width reduction loop.

The [pentest follow-up](../security/pentest/v0.32.1.md) extends the width
tests to half-width and top-limb-one moduli, and adds two two-limb Kani
harnesses. The latter cover selected carry and cancellation cases, not
all inputs. Run the proof command above when reviewing arithmetic changes;
the routine CI gate exercises the production-width tests, not Kani.

## Native execution

The [native result table](../assurance/fixed-limb/v0.32.1-platforms.tsv)
records the release-profile `--test montgomery` executable for each target
on Rust 1.90.0 and 1.100.0. Every executable passed all three width tests
(2048, 3072, 4096 bits). All builds used a Git archive of `Cargo.toml`,
`Cargo.lock`, `rust-toolchain.toml` and `crates/` from source commit
`260b5670b4576bfd0377e1df391454cdf0cdc7ba`, built locked and offline.

Linux x86-64 and macOS ARM64 (27.2.1) built and ran locally on each host.
The Linux ARM64 (musl), Linux RV64 (GNU), and Windows x64 MSVC tests were
cross-built on Linux and executed on their respective operating systems.
Windows 11 build 26300.9974 ran as a KVM guest using the host x86 CPU, not
on bare metal. Executable SHA-256 was checked before and after each run;
transferred binaries also matched their originating build. The earlier
Linux ARM64 and RV64 QEMU-user checks are separate, not additional native
results. The table predates the typed-residue follow-up and is not evidence
of fresh native execution of that API on all five platforms.
These are functional tests of the new arithmetic, not timing
measurements, RSA qualification, or release approval.
