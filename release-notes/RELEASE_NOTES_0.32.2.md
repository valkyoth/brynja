# v0.32.2 — Fixed-limb modular exponentiation (internally tagged)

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
explicit clear, drop, and unwinding within the window loop. The archive
consumers also run the [varied-modulus regression](../crates/brynja-math-fixed/tests/moduli.rs):
six public cases per width, including full-width odd composites with
irregular limbs, shorter moduli and the all-ones boundary. The wide,
short and guarded operations are checked against Python integer `pow`;
run `python3 scripts/cryptography/fixed_limb_moduli_vectors.py --check`
to reproduce all 18 fixtures. Both endpoint archive consumers now run
13 host tests and check that the secret method compiles only with the opt-in.
The original native records below predate these additional fixtures. The
nine bounded Kani harnesses do not prove end-to-end secrecy.

**One linked observation, not qualification:** on Linux x86-64, Rust
1.100.0, the release `secret_power` test ELF (SHA-256
`da05e09b6256e1f4a3b932145681280a415b893e57913ec23810861061a1c2c0`)
used four successive 96-limb scans in the 3072-bit owner's table selection.
The four table loads used fixed base offsets and a public limb counter;
the digit supplied comparison masks, not a lookup index. The binary also
stored the two-bit digit in a stack slot. Clearing the named integers and
output guard does **not** establish erasure of that spill or registers.

### Native execution and linked table selection

All five platform runs are complete for source commit
`4c6cfd78381f69ec8add1b9f430c9684602c93ed`. The
[executable record](../assurance/fixed-limb/v0.32.2-platforms.tsv) gives
the suite, compiler and binary SHA-256. Each of the 30 executables passed
three width tests: 90 executions, not 90 distinct vectors. Linux x86-64 and
Apple Silicon built and ran locally. Linux ARM64 (musl), native Linux RV64
(GNU), and Windows x64 MSVC ran Linux-cross-built binaries on the target OS.
Windows 11 build 26300.9974 ran in a KVM guest using the host x86 CPU.
Executable hashes matched before and after execution. No entry in this
table is a build-only or QEMU-user result.

For replay, use a Git archive of that commit's `Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml` and `crates/`. For each compiler and target:

```sh
cargo +"$version" test --release --locked --offline --target "$target" \
  -p brynja-math-fixed --features secret-exponent \
  --test exponent --test rsa_bounds --test secret_power \
  --no-run --message-format=json
```

Hash each reported executable and run it on the target with
`--test-threads=1`. Check the digest again afterward. Different build
paths, SDKs or linkers may give different digests; do not apply recorded
addresses to a different binary.

The [selection index](../assurance/fixed-limb/v0.32.2-selection.tsv) gives
inclusive instruction addresses in the `secret_power` executable for
each width. Join on target and Rust version to find the digest. For
example, on the matching Linux x86-64 Rust 1.100.0 binary:

```sh
llvm-objdump -d -C --x86-asm-syntax=intel --start-address=0x2fef2 \
  --stop-address=0x30033 ./1.100.0-secret_power
```

In the indexed regions each window selected a power by scanning four rows
of 64, 96 or 128 limbs. Linux x86-64 and Windows x64 used frame offsets
and limb counters for the loads and stores; AND/XOR combined the words.
Both ARM64 targets used word loads, masks and a four-byte stride to a
fixed bound. RV64 assembled words from byte loads and stored the masked
result in bytes. The digit fed the masks; it did not index a table row.
The ELF and Mach-O owners had symbols. In the stripped Windows PE, the
regions were identified by the four consecutive mask-barrier loops and
their limb counts, not by source-level symbols.

### Linked exponent traversal, arithmetic and output

The [operation index](../assurance/fixed-limb/v0.32.2-operation.tsv)
extends the table review to all three widths in the same ten tested
`secret_power` binaries. Each row names eight **instruction addresses**,
not ranges or counts of executed instructions. Look up the executable
SHA-256 by target and Rust version in the platform record above. The
disassembly was regenerated from the matching executables.

- **Traversal:** at `exponent_load` the owner reads a byte at the current
  position in the borrowed exponent. The byte position advances by one;
  the window position, not the byte value, selects the shift.
  `digit_shift` locates the variable shift feeding the four-row selection
  reviewed above. For example, Linux x86-64 / 1.90.0 / 2048 compares the
  byte index with 256 before the load at `0x3379a`; the shift at
  `0x337c7` handles a window from that byte. A shift-count bounds check
  is not a test of the exponent value.
- **Arithmetic:** `product_mul` locates a limb product in the power loop
  or its called product helper. `reduction_mul` is in the bounded
  reducer used for the final decode. The surrounding instructions show
  the multiply, accumulation and carry (integer multiply/add on x86
  and RV64, widening multiply-add on ARM64). At
  `reduction_mask_call` the reducer uses the word-mask barrier and
  combines the candidate words rather than indexing by the borrow.
  The arithmetic addresses can be outside the owner when the compiler
  did not inline the helper.
- **Output and lifetime:** `decode_call` is the call to the final
  reducer; `output_copy_call` is the subsequent transfer of the
  big-endian result into the destination. RV64 uses a call to
  `memcpy`; the other builds call a byte-copy helper. `cleanup_call`
  marks the first clear *after that transfer*, for temporary storage.
  It does not clear the live result. Explicit clearing and dropping
  the returned guard are covered separately by the functional tests.
  In the Windows PE files, unwind ranges locate the owner; the copy
  and clear callees were identified by their load/store loops, not by
  assuming the PE retained Rust symbol names.

To replay, first compare `sha256sum` of the executable with the platform
record, then disassemble it as above with a range around the indexed
address. For example, the Linux x86-64 / 1.100.0 / 2048 reducer's
subtraction, mask construction and selection can be inspected with:

```sh
llvm-objdump -d -C --x86-asm-syntax=intel --start-address=0x31300 \
  --stop-address=0x31390 ./1.100.0-secret_power
```

This completes the scoped linked-code inspection, **not** a timing
qualification or exhaustive branch/address analysis. The observations
are of normal paths in these test executables, not every unwind path,
compiler spill, downstream binary or microarchitecture. They do not
admit private RSA operations or registry publication.
