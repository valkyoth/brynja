# v0.32.0 — Fixed-limb integer foundation (internally tagged)

The unpublished [brynja-math-fixed](../crates/brynja-math-fixed/README.md)
leaf provides 2048-, 3072- and 4096-bit unsigned integers. It has no heap,
hardware dispatch, façade feature or new external dependency. Its only
dependency is the existing core crate for comparison results and clearing.

Import and export use exactly the selected number of big-endian bytes. A
short encoding is not silently padded, and a long encoding is not truncated.
All limb values are normalized by construction: one 32-bit digit per limb,
with leading zero limbs retained. Addition and subtraction wrap and return
the carry or borrow. Shifts take public counts and yield zero at or above the
width. The public width selector accepts exact bit counts, not key material.
No DER parsing, RSA key acceptance, multiplication or exponentiation is implied.

## Reproduce

```sh
python3 scripts/cryptography/check-fixed-limb.py
cargo kani -p brynja-math-fixed
```

The first check executes all three real widths on the host at Rust 1.90.0
and 1.100.0 and compiles the library for bare-metal Cortex-M. A base-256
reference checks addition, subtraction and propagated flags; a bit-position
reference checks both shifts. Cases include all-zero and all-one chains,
nonuniform operands, extreme shift counts and unchanged output on width
errors. Kani checks an arbitrary pair of 32-bit limbs and incoming bit against
widened integer equations. A second harness checks the production arithmetic
and comparison loops instantiated for two limbs against native 64-bit
arithmetic, including conditional assignment and swap using the comparison.
A third checks two-limb in-place import/export and shifts in both directions
for arbitrary input and any public shift count. These functional proofs do
not establish whole RSA-width arithmetic, destruction or timing.

## Platform execution

The [native results and executable hashes](../assurance/fixed-limb/v0.32.0-platforms.tsv)
are for source commit `b3ec655e38bcf85320af7c83b6efa3a231c6d94a`.
Linux x86-64, macOS ARM64 (27.2.1), Linux ARM64 (musl), Linux RV64 and
Windows x64 MSVC each ran all four tests at both compiler endpoints. The
Mac compiled the committed sources locally. Linux ARM, RISC-V and the
Windows 11 x64 guest (build 26300, KVM with host CPU) ran cross-built
executables, with SHA-256 checked against the originating builder before and
after execution. On Windows, both PE binaries passed the width-policy test
and all three arithmetic-width tests. The ARM executables also passed under
QEMU emulation; that replay is not counted as another native platform.

After the [scope review](../security/pentest/v0.32.0.md), all five platforms
reran the four full-width integration tests on Rust 1.90.0 and 1.100.0
for the hardened leaf at `a9b3bb14cb1c53ef8a9d391e1767dd33c63fe1b5`.
The [follow-up executable hashes](../assurance/fixed-limb/v0.32.0-review-platforms.tsv)
are separate from the original measurements. The Linux host additionally
ran the two-limb shift regression and all three Kani harnesses. These runs
do not stand in for the pending security retest.

On a native builder with the two Rust toolchains and locked dependencies
available, run from the indicated checkout:

```sh
cargo +1.90.0 test --locked --offline --release -p brynja-math-fixed --test foundation
cargo +1.100.0 test --locked --offline --release -p brynja-math-fixed --test foundation
```

These are functional checks, not timing or erasure qualification. No evidence
from the preceding Poly1305 milestone qualifies this leaf. Final release checks
remain separate; there is no registry publication.
