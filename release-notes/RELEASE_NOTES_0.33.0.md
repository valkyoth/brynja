# v0.33.0 — Fixed-width prime-field foundation (internally tagged)

The first concrete field is GF(2^255 − 19), the prime specified in
[RFC 7748 §4.1](../rfc/rfc7748.txt). The unpublished `brynja-math-prime-field`
leaf depends only on `brynja-core`. There is no runtime modulus, RSA-limb
dependency or façade export. Canonical import is strict; it is deliberately
not RFC 7748's permissive wire decoder. This work does not implement X25519.

For canonical inputs the byte-wise sum is at most 2p−2, below 2^256;
one conditional subtraction suffices. After a borrowed subtraction the
wrapped result plus p modulo 2^256 is canonical. Portable multiply and
512-bit reduction use the same bit recurrence, accumulating the consumed
prefix times the field operand (or one) modulo p. This is a correctness
baseline, not a high-performance or timing-qualified implementation.

Run `python3 scripts/cryptography/check-prime-field.py` for the
independent Python integer fixture, debug and release tests on Rust
1.90.0 and 1.100.0, and bare-metal Cortex-M compilation. The fixture
covers canonical boundaries, carries and borrows, an all-ones wide
integer, p², and deterministic dense operands.

### What the arithmetic proofs cover

The [Kani harnesses](../crates/brynja-math-prime-field/src/proofs.rs)
exercise the production 32-byte implementation, using two 128-bit words as
an independent reference. The import proof takes **any** 32-byte string:
acceptance is equivalent to its little-endian integer being below p, and
accepted bytes round-trip unchanged. The sum and difference proofs take
**any pair of canonical elements**, including values that cross the 128-bit
carry boundary or the field modulus. For the sum the reference tests bit
255 after adding 19. For a negative difference it subtracts 19 modulo
2^255. These harnesses do not assume either operand fits in a small limb.

The fourth harness passes an arbitrary byte and an arbitrary one-byte field
factor through all eight bit steps of the production accumulation loop and
compares the result with their integer product. It does **not** prove
full-width multiplication, squaring or 512-bit reduction.

All four passed with `cargo kani -p brynja-math-prime-field` (Kani 0.68.0, CBMC 6.11.0;
unwind bound 34). These are functional properties of Rust source, not
proofs of emitted-code timing, erasure or cryptographic protocol security.

The [reviewed digest](../assurance/prime-field/kani-source.sha256) binds the
two crate source trees, manifests and package-root build scripts, the workspace
settings (including inherited dependency bindings, resolver, lints and profiles),
the two packages' lockfile entries, the Rust toolchain file and any repository
Cargo config. The gate also checks Cargo's actual locked, offline resolution:
the field must depend only on the reviewed local core, and core on nothing.
Unrelated workspace dependency declarations and lockfile package rows are
excluded, so a façade-only version bump does not invalidate field evidence.
Included config files are unsupported and require review.

This detects stale repository inputs; it does not attest the host environment
or prove that a maintainer ran the solver. If the record is stale, run
`python3 scripts/cryptography/prime_field_proofs.py --replay` with Kani
installed. The command prints the replacement digest only after an actual
successful run with all four named harnesses and unchanged source inputs.
Review the source and tool configuration before updating the digest.
Routine CI does not need Kani installed.

### Packaged consumer

The [external consumer](../assurance/prime-field/consumer/src/lib.rs)
depends on the unpacked field archive. At both compiler endpoints it
evaluates a compound expression using a wide integer above 2^255 and
rejects a noncanonical input without changing its output. It also replays
the two integration tests (including all 30 vector rows) **from the archive**.
Cargo metadata must resolve exactly the consumer and the unpacked field
and core manifests. A positive import control builds; direct construction
and a 31-byte import must fail with their expected compiler errors.
The consumer library itself compiles for Cortex-M without its test dependencies.
Run `python3 scripts/cryptography/check-prime-field-package.py` for just
this check. Nothing is installed into a registry.

### Platform execution

The [platform record](../assurance/prime-field/v0.33.0-platforms.tsv) lists
only test binaries actually executed, built from commit `ac311b77` on Rust
1.90.0 and 1.100.0. Each ran strict decoding and the same 30-row arithmetic
fixture. Linux x86-64 and Apple Silicon built and ran locally; the Linux
ARM64 musl and RV64 GNU binaries were cross-built and ran on their native
Linux builders. The MSVC binaries ran in Brynja’s own Windows 11 Pro x64
KVM guest (10.0.26300.9711). Its SMBIOS identity matched the Brynja launcher;
`Win32_DeviceGuard` reported VBS running (status 2) and Memory Integrity
running (service 2). The binaries ran as ordinary Windows processes, not
inside an enclave. Executable hashes were checked before and after execution.
To replay, build with
`cargo test --locked --release -p brynja-math-prime-field --test field --target <target> --no-run`
and run the resulting test executable on the named target.

All five hosted platform rows passed at both compiler endpoints. Release
review remains open. No field inversion,
square root, scalar, point, secret-key or acceleration claim.
