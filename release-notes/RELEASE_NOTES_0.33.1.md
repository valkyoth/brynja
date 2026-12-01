# v0.33.1 — Prime-field inversion, square roots and scalar primitives (internally tagged)

The unpublished field leaf now provides conditional negation, inversion and square roots
modulo 2^255 − 19. Inversion uses a fixed addition chain for p − 2;
zero returns no inverse. These are public-input APIs, not timing-qualified
operations for private keys.

The field tests compare inverses with Python's integer modular inverse and
check multiplication back to one. The existing field proofs cover canonical
import, addition, subtraction and one-byte accumulation, not inversion or square roots.

For square roots, the implementation uses the candidate and correction for
p = 5 mod 8 described in [RFC 8032 §5.1.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.1).
It verifies the square before returning the even root, and returns `None` if
neither candidate works. Tests construct squares from known roots and
independently check the nonsquares with Euler's criterion.
The same tests passed against unpacked archives on Rust 1.90.0 and 1.100.1.
Separate scratch builds confirmed that removing the correction, the even-root
selection, or the nonsquare rejection makes the boundary test fail.

The separate `Scalar25519` type represents public residues modulo the
[RFC 8032 subgroup order](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1).
Its 32-byte importer rejects L and above; its 64-byte reducer accepts every input.
The 44 Python integer fixtures exercise multiples of L and their neighbors,
the high half of the input, dense inputs and the largest 512-bit integer.
The complete Kani replay passed all six harnesses on the field sources at
`6d23c099` (Kani 0.68.0, CBMC 6.11.0). Alongside the four field foundation
properties, it verified exact scalar import and one reduction step from any
canonical accumulator. The [source digest](../assurance/prime-field/kani-source.sha256)
matches the release candidate. These proofs do not cover the entire 512-bit
traversal, inversion, batch inversion, square roots or machine-code timing.

The full-check compiler advances to Rust 1.100.1; the MSRV remains 1.90.0.
Historical platform observations retain their original compilers.
The opt-in sanitization adapter now selects exactly 2.2.1, with no features
or transitive runtime packages. See the [admission review](../docs/sanitization-admission-review.md).

The [legacy SHA-1/MD5 consumer replay](../assurance/legacy-hash-public-api/current/README.md)
records current results separately from the original v0.24.20 checksums.

Public field batch inversion stages all results in caller workspace using one
inversion for a nonempty batch. A zero rejects the entire batch; a workspace
length mismatch takes precedence and changes neither slice. Tests compare
28 batched outputs with Python integer inverses, and cover empty and singleton
batches, a zero in each position, short and long workspace, and guard unwinding.

### Platform execution

The [platform record](../assurance/prime-field/v0.33.1-platforms.tsv)
lists optimized test executables from the field sources at `6d23c099`.
Linux x86-64, Linux ARM64, Linux RV64, macOS ARM64 and Windows x64 each ran three suites
with Rust 1.90.0 and 1.100.1: one unwind-cleanup test, six field tests, and
two subgroup scalar tests. ARM Linux and RV64 used cross-built binaries on
native hardware; Apple Silicon built and ran its own binaries. The six MSVC
executables ran as ordinary processes in the dedicated Brynja Windows 11 Pro
x64 KVM guest (build 26300); its SMBIOS identity matched the launcher and
Device Guard reported both VBS and Memory Integrity running. The tests did
not change the guest's PowerShell execution policy. Each run
checked the named test results, zero skipped tests, and the executable's
SHA-256 before and after execution. These are public-input functional tests,
not timing or physical-erasure qualification.

To reproduce a row, build `cargo +<rust> test --locked --release
-p brynja-math-prime-field --target <target> --lib --test field --test scalar
--no-run`, then run each resulting test executable on the matching OS and
architecture. The Linux ARM64 rows use the musl target and RV64 the GNU
target. A cross-build alone is not a platform pass.

The five hosted targets passed at both compiler endpoints (90 test results
across 30 executables). Pentest and the review-dependent release gate remain open.
There is no curve API or registry publication.
