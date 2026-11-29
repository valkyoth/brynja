# v0.32.0 — Fixed-limb integer foundation (in development)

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
arithmetic. Neither proves whole RSA-width arithmetic, destruction or timing.

No native or timing result from the preceding Poly1305 milestone qualifies
this leaf. At both Rust endpoints the foundation suite ran on Linux x86-64
and under QEMU for Linux ARM64 (musl) and Linux RV64. Linux ARM64 (GNU),
macOS ARM64 and Windows x64 MSVC were cross-checked with `cargo check`;
this is not native execution on those systems. Native platform execution
and final release checks are separate; there is no registry publication.
