# Sanitization Adapter Admission Review

## Current admission: 2.2.1 (v0.33.1)

The adapter selects exactly `=2.2.1`, with default features disabled and no
transitive runtime dependency. The signed upstream tag and published VCS
metadata identify commit `4ed62faccdb5776a9bf92996bada48fb79e51ad9`.
The registry checksum and the downloaded archive SHA-256 both equal
`c1df31a051e54e3a9762c4475dca19f1a2c6cf025cd1861cd1125f82724a6516`.
All 15 published Rust source files match 2.2.0 byte for byte. The optional
derive dependency advances to 2.2.1 but remains disabled. Neither the MSRV
nor the adapter's erasure guarantees change. See the [admission record](../security/dependency-admissions/sanitization-2.2.1.toml).

## Historical admission: 2.2.0

The adapter now pins `=2.2.0` with defaults disabled. The independently
downloaded crates.io archive SHA-256 is
`943128f5d9f0bff679610a0026f198aff9f03db88fd6957975bc1d3ccb3c211c`.
Comparing every published `src/` member to 2.1.1 found no additions,
removals or byte changes. The selected graph still has no transitive
dependencies. The [admission record](../security/dependency-admissions/sanitization-2.2.0.toml)
identifies the release, review and evidence; historical evidence below
applies to its named version, not automatically to this release.

## Historical admission: 2.1.1

Status: admitted only for conditional implementation of the separately selected
`brynja-sanitization` package at v0.11.2; no Brynja production dependency graph
edge outside that adapter is authorized. The exact dependency was re-reviewed
and advanced at v0.24.22 and v0.24.52.

Checked: 2026-10-17.

## Decision

Brynja admits the crates.io release `sanitization 2.1.1` as the sole candidate
for a protocol-neutral downstream adapter. The future adapter must exact-pin
that release, disable default features, select no features, and use
adapter-owned wrapper types. One adapter will serve modern and legacy callers;
`brynja-legacy-sanitization` is rejected because secret-memory destruction has
no irreducible legacy-only semantics.

The v0.24.52 maintenance review compared both published archives: every `src/`
member is byte-identical between 2.1.0 and 2.1.1. Only README, Cargo manifests,
Cargo.lock and VCS metadata differ. The normalized manifest retains the same
features and dependency-free, default-off selected graph; its optional derive
pin advances to 2.1.1 but remains disabled. The homepage removal and upstream
development-lock updates change no selected Rust implementation. The previous
2.1.0 admission record remains preserved, rather than rewritten.

Historically, the v0.24.22 re-review advanced the adapter's exact dependency from 2.0.4
to 2.1.0. Unlike the previous patch update, the admitted no-feature TCB files
`src/owned.rs` and `src/wipe_backend.rs` are **not byte-identical**. The
reviewed additions provide `str` sanitization and an exclusive mutable byte
view that replaces UTF-8 with valid NUL bytes. New allocation-enabled String
helpers preserve allocation provenance and UTF-8 during clearing; allocation
and multi-pass features remain disabled here. The new `str` comparison is
also outside the adapter's exposed surface.

The existing `SecretBytes<N>` implementation and its byte-erasure path are
unchanged. No string, boxed-storage, secrecy, derive, zeroize, or other companion
API is exposed or activated by Brynja. The added always-compiled string unsafe
boundary is nevertheless included in the inherited TCB review and new source
hashes; the previous 2.0.4 hashes remain recorded separately. This decision
does not authorize another unsafe block in Brynja or replace mandatory
`brynja-core` destruction. The upstream signed tag and published archive bind
the reviewed sources; the upstream report is evidence input, not independent
verification of Brynja. This dependency delta requires the owner pentest.

| Property | Reviewed value |
| --- | --- |
| Package | `sanitization 2.1.1` from crates.io |
| Latest stable check | `2.1.1` on 2026-10-17 |
| Release source commit | `69af1ce12ad03ca70b25e70d0173c9cdf7119ec6` |
| Externally reviewed code commit | `60e1e97c362006ea64c8eec9b11015d5dfa63df9` |
| Package SHA-256 | `0f6ebfd4675a15689bc97e4aa870d96c6aba71508b8b2b810e25d228eba04d8f` |
| License | MIT OR Apache-2.0 |
| Rust / edition | Rust 1.90, edition 2021 |
| Runtime model | `no_std`, no allocator, no build script, no native link |
| Selected Cargo features | none; default features disabled |
| Activated runtime graph | only `sanitization 2.1.1`; no transitive package |
| Advisory result | no RustSec advisory found on 2026-10-17 |
| Upstream reported pentest | PASS, 2026-10-16, zero open findings; not a Brynja review |

The machine-readable authority for these values is
`security/dependency-admissions/sanitization-2.1.1.toml`. The package hash is
both the crates.io index checksum and the SHA-256 of the downloaded `.crate`
archive. Its `.cargo_vcs_info.json` binds the archive to the release source
commit above.

## Feature And Dependency Closure

The admitted manifest form is exactly:

```toml
sanitization = { version = "=2.1.1", default-features = false }
```

Cargo metadata and the isolated lockfile resolve one runtime package and no
runtime dependencies. In particular, `zeroize`, `sanitization-derive`, serde,
and subtle are optional upstream edges and remain absent. The upstream default
`asm-compare` feature is also disabled. Allocation, native memory locking,
guard pages, canaries, cache flushing, register scrubbing, multi-pass clearing,
hardware-secret traits, derive, interoperability, Serde, strict comparison,
and all named profiles are outside this admission.

Upstream test-only dependencies are evidence tooling, not members of the
selected runtime graph. Brynja does not re-export them, run them in production,
or count their guarantees as adapter guarantees.

The independent, unpublished fixture under
`assurance/sanitization-admission` instantiates the exact manifest and an
opaque, non-empty, adapter-owned fixed-size wrapper without joining the Brynja
workspace. Six behavior tests and three compile-fail tests cover explicit
complete clear, closed initialization failure, transactional replacement failure, panic
unwind, redaction, empty-storage rejection, non-clonability, and rejection of
rich error payloads at both fallible API boundaries. The tag gate
rebuilds this fixture across the full compiler and target matrix.

## Unsafe And Destruction Review

The selected package forbids unsafe code generally and opens named internal
exceptions. With no features, the inherited source trusted computing base
contains the volatile erasure backend and the always-available atomic
`ConsumeOnceSecret` implementation. Feature-gated platform assembly, native
mapping, memory-lock, guard-page, canary, cache-flush, and register-scrub code
is not selected. The v0.11.2 adapter is limited to fixed-size
`sanitization::SecretBytes<N>` storage and must not expose the consume-once or
optional platform surfaces without a new numbered review.

`SecretBytes<N>` owns exactly `N` inline bytes, is not `Copy` or `Clone`,
redacts `Debug`, supports closure-scoped access, clears through per-byte
volatile writes and fences, and clears on explicit request and Drop. Its
fallible constructor clears partially generated output; replacement builds a
clear-on-drop candidate before clearing and swapping the old value; panic
unwind drops the candidate. Complete fixed-size backing is cleared, so there is
no allocation-capacity tail in this admitted surface.

The comparison against v0.11.0 found compatible ordinary-RAM destruction
behavior for explicit clear, Drop, fallible initialization, replacement,
error, unwind, optimizer resistance, and complete fixed-size storage. It did
not find an equivalent for Brynja's protocol-specific typed initialization and
destruction-duty state machine. Therefore the adapter cannot become the engine
owner or authoritative protocol erasure mechanism: bytes crossing into a
Brynja engine remain governed by `brynja-core`'s v0.11.0 owner and destruction
contract.

Upstream evidence includes MIR/LLVM IR/assembly inspection, Miri, bounded Kani
harnesses, native tests, target-specific evidence, and the independent 2.1.0
pentest. The 2.1.0 upstream review covers the full 2.0.4-to-2.1.0 delta and has
no open finding. Those are useful inputs, not proof of all compilers, runtimes,
targets, hardware behavior, or Brynja integration.

## Frozen Adapter Boundary

At v0.11.2, `brynja-sanitization` may define an opaque
`SanitizedSecret<N>` wrapper around `sanitization::SecretBytes<N>` and narrow
explicit methods that preserve redaction and ownership. It must satisfy all of
the following:

- applications select the package with a direct dependency; no facade feature,
  default feature, `all-features` shortcut, engine edge, or implicit activation
  exists;
- the adapter owns every public wrapper and trait implementation, uses no
  orphan-rule workaround, and provides no blanket or implicit conversion;
- conversion into or out of Brynja protocol storage is explicit and
  caller-auditable; storage ownership cannot be shared or ambiguous;
- fallible byte sources return only a Brynja-owned, zero-sized
  `SourceFailure`; callers clear source-specific sensitive error state before
  collapsing it, and no arbitrary error payload may cross or be discarded at
  the adapter boundary;
- modern and legacy applications use the same wrapper contract while their
  engines, credentials, state, caches, and tickets remain isolated;
- `brynja-core` stays mandatory and authoritative for every protocol-owned
  secret region and all destruction failure handling;
- the adapter remains outside `brynja-fips-module`, every validated-module
  dependency closure, and every FIPS claim; it cannot satisfy or imply FIPS
  SSP destruction or certificate coverage.

The adapter itself may depend on the exact `sanitization` release and the
narrow frozen `brynja-core` contracts needed for explicit transfer. No Brynja
facade, core, provider, modern engine, or legacy engine may depend back on the
adapter.

This closed error rule remediates the v0.11.1 review finding that the initial
candidate accepted generic errors and could normally drop a secret-bearing
error payload. The finding never reached the production graph; the candidate
and admission validator now make that API shape a compile-time and policy
failure.

## Compatibility And Target Evidence

An isolated no-default-features candidate compiled with Rust 1.90.0, 1.91.0,
1.92.0, 1.93.0, 1.94.0, 1.95.0, 1.96.0, 1.96.1, 1.97.0, 1.97.1, 1.98.0, 1.98.1,
1.99.0, and 1.99.1. Rust 1.99.1 cross-checks passed for Linux, Windows MSVC, FreeBSD, macOS, Android,
iOS, embedded ARM, embedded RISC-V, and `x86_64-unknown-none`; WASM also
compiled as an explicitly weaker compatibility target.

Only Linux was executed locally for this downstream candidate. The remaining
checks are compile-only and inherit no runtime or timing claim. Upstream
classifies x86_64 Linux as Tier A, AArch64 Linux/Windows/macOS as Tier B native,
BSD/Android/iOS/embedded as Tier B or B/C compile-only, and WASM as Tier C.
Brynja preserves those distinctions rather than promoting cross-compilation to
native evidence.

## Residual Risk And Re-review

The adapter cannot guarantee cleanup after abort, forced termination,
`mem::forget`, or equivalent destructor bypass. It cannot erase earlier Rust
moves, compiler spills, registers, caches, DMA copies, dumps, swap,
hibernation, privileged inspection, allocator metadata, or physical memory.
WASM does not provide native-equivalent volatile semantics. Miri does not prove
OS behavior, and Kani does not prove real concurrent execution. Neither the
upstream pentest nor this admission is FIPS validation or independent
verification of Brynja.

Every listed change forces a new admission review. This includes any new
upstream release, checksum, source, license, MSRV, feature, dependency, unsafe
boundary, target guarantee, advisory, or behavior, as well as any proposed
selected feature, conversion, allocation mode, engine/facade/FIPS edge, or
ownership change. A failed review withholds or removes the adapter; it never
weakens or removes Brynja's own destruction path.
