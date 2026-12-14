<p align="center">
  <b>Security-first, first-party Rust, no_std cryptography and secure protocols.</b><br>
  Built in small reviewable releases with strict modern, legacy, and research isolation.
</p>

<div align="center">
  <a href="https://crates.io/crates/brynja-crypto-cpu">Crates.io</a>
  |
  <a href="https://docs.rs/brynja-crypto-cpu">Docs.rs</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/docs/RELEASE_PLAN.md">Release Plan</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/docs/threat-model.md">Threat Model</a>
  |
  <a href="https://github.com/valkyoth/brynja/blob/main/SECURITY.md">Security</a>
</div>

<br>

<p align="center">
  <a href="https://github.com/valkyoth/brynja">
    <img width="840" src="https://raw.githubusercontent.com/valkyoth/brynja/main/.github/images/brynja.webp" alt="Brynja security-first Rust cryptography and secure protocols overview">
  </a>
</p>

# brynja-crypto-cpu

> [Official Brynja crate directory](https://github.com/valkyoth/brynja#workspace) · [Modern façade on crates.io](https://crates.io/crates/brynja).
> Prefer the façade’s algorithm-specific execution features. Depend on this crate directly only for its low-level CPU authority and kernel contracts; a Cargo feature does not establish hardware support.

Optional, allocation-free `no_std` first-party CPU kernels and execution
authority. Complete hash framing, padding and streaming belong to algorithm
leaves; raw compression or permutation is not a complete hash API.

## Cryptography Verification Status

Project test results and their exact scope are recorded in the
[completed project checkpoint](https://github.com/valkyoth/brynja/blob/main/release-notes/RELEASE_NOTES_0.25.2.md#completed-checkpoint-handoff-2026-10-31)
and its linked native/retest records. These are project assurance results,
not independent cryptographic certification or coverage of every deployment.

✅ marks an implemented API within the stated feature/platform scope, not
independent review, certification or unrestricted deployment approval.
Qualification limits remain separate from implementation completion.

Dedicated x86 SHA-512 is available through the opt-in static/runtime kernel
identity `X86Sha512`, requiring `sha512,avx2,avx` and OS-enabled XMM/YMM state
(Rust's SHA512 feature implies AVX2).
Ordinary and distinct clearing-owner execution have SDE and compiler-cleanup coverage;
dedicated x86 SHA512 silicon has not been tested. SHA-NI and AVX-512
do not substitute for SHA512. See the
[dedicated execution contract](https://github.com/valkyoth/brynja/blob/main/docs/x86-sha512-execution.md).

| Capability | Implemented | Independently verified |
| --- | --- | --- |
| Hardened SHA-224/256 batch compression with clearing packed storage | ✅ Implemented; CPU foundation | ❌ No |
| Hardened SHA-512-family batch compression with clearing packed storage | ✅ Implemented; CPU foundation | ❌ No |
| Hardened independent-state Keccak AVX2 / NEON with clearing storage | ✅ Implemented; CPU foundation | ❌ No |
| SHA-512-family four-lane AVX2 / two-lane NEON compression | ✅ Implemented | ❌ No |
| Keccak four-state AVX2 / two-state NEON permutation | ✅ Implemented | ❌ No |
| Independent-message SHA-224/256 AVX2 / NEON kernels | ✅ Opt-in, platform-limited | ❌ No |
| Static x86-64 SHA-256 and AVX2 Keccak execution | ✅ Opt-in | ❌ No |
| Dedicated x86 SHA-512 ordinary and hardened execution | ✅ Implemented; SDE tested; dedicated silicon not tested | ❌ No |
| Static AArch64 SHA-256, SHA-512 and SHA3 Keccak execution | ✅ Opt-in | ❌ No |
| AES and GHASH kernels for supported x86-64 and AArch64 owners | ✅ Opt-in | ❌ No |
| Four-block ChaCha20 (SSE2 or NEON) | ✅ Opt-in | ❌ No |
| Poly1305 (AVX2, NEON or Linux RV64 V) | ✅ Opt-in, platform-limited | ❌ No |
| Low-level hosted-authority boundary | ✅ Platform proof required | ❌ No |
| Hardened SHA-2 and Keccak sessions with clearing scratch | ✅ Opt-in | ❌ No |
| RISC-V Zknh SHA-256/SHA-512 candidates | 🚧 QEMU/codegen only; unadmitted | ❌ No |

Here, "unadmitted" means experimental candidate code that is not enabled for
normal application execution. RISC-V completion is deferred until real hardware
is available; this does not disable the separate implemented x86/Arm APIs.

No independent cryptographic review, side-channel certification or FIPS
140-3 validation is claimed.

## Use

The separate default-off `sha256-hardened-batch` feature exposes the
`sha256_hardened_batch::{Authority, Session, Workspace}` compression foundation.
AVX2 handles eight independent states; little-endian AArch64 NEON handles four.
The packed workspace clears on every operation exit and Drop. Caller-provided
raw states and blocks remain caller-owned and must be cleared by their owner.
The separate `sha512-hardened-batch` feature exposes the equivalent
`sha512_hardened_batch` owners for four AVX2 or two NEON states. These are raw
compression APIs; complete framing and typed secret outputs live in the SHA-2
crate's `hardened_batch` and `hardened_batch512` modules. Distinct hosted batch
adapters are available in `brynja-crypto-cpu-std`. Neither feature enables or reuses ordinary
batch storage. See the
[implementation design](https://github.com/valkyoth/brynja/blob/main/docs/hardened-multibuffer-owners.md).

The default-off `keccak-hardened-batch` feature similarly exports distinct
`keccak_hardened_batch::{Authority, Session, Workspace}` owners. AVX2 permutes
four independent states; little-endian AArch64 NEON permutes two. Use
`Session::permute` for word states or `permute_bytes` for canonical little-endian
byte states. Both preserve caller state on rejection and clear all packed
workspace regions on every exit. These are raw permutation APIs, not hashing or
padding APIs; the caller still owns its state and all copies. Complete hardened
SHA-3/SHAKE/cSHAKE framing is available in `brynja-hash-sha3::hardened_batch`.

The separate default-off `sha256-batch` feature exposes independent-message
AVX2 (eight lanes) and AArch64 NEON (four lanes) compression. Both raw states and
blocks require explicit `PublicData` classification; no zeroization is provided.
Use `brynja-hash-sha2::batch` for complete hashing, padding and transactional output.

```rust
use brynja_crypto_cpu::sha256_batch::Kernel;
assert_eq!(Kernel::Avx2.width(), 8);
assert_eq!(Kernel::Neon.width(), 4);
// Authority::for_compiled_target requires the complete compiled target bundle.
// Reports/feature booleans cannot mint a session or platform authority.
```

See the [batch API and deployment contract](https://github.com/valkyoth/brynja/blob/main/docs/sha256-batch-execution.md).

Select raw CPU authority only when implementing an explicitly admitted route.

To use the published crate:

```sh
cargo add brynja-crypto-cpu --no-default-features --features static-execution
```

For an unpublished candidate or matching local checkout instead:

```sh
cargo add brynja-crypto-cpu --path /path/to/brynja/crates/brynja-crypto-cpu --no-default-features --features static-execution
```

Inspect a target-specialized authority, handling unsupported targets explicitly:

```rust
use brynja_crypto_cpu::static_execution::{Authority, Kernel};
if let Ok(owner) = Authority::new(Kernel::X86Sha256) {
    let _session = owner.session().unwrap();
    assert_eq!(owner.report().kernel, Kernel::X86Sha256);
}
```

This does not itself hash a message. Prefer an algorithm leaf for complete
operations. The example executes a startup KAT only when the complete target
bundle is compiled; the deployment must uphold that bundle on every CPU
the process can run on.

## Hardware and SIMD selection

`poly1305-avx2` adds a default-off
x86-64 Linux or Windows MSVC capability. Probe once per handle; the startup tests
must pass. Applications should use the one-time-key owner in
`brynja-mac-poly1305`, not the low-level accumulator interface. This feature
does not select a backend for AEAD or pin threads to CPUs.

`poly1305-rvv` is a standalone RV64 Linux opt-in. Its thread-local handle
checks HWCAP V and reads the current Linux vector state before its startup
self-test. If either cannot confirm support, admission fails without executing
the kernel. The crate never asks the OS to enable V. Most users should use
the one-time-key API in `brynja-mac-poly1305`.

`poly1305-neon` is the corresponding default-off static capability for
little-endian AArch64 Linux/macOS NEON builds. Prefer the clearing one-time-key
owner in `brynja-mac-poly1305`; a successful startup test does not establish
CPU affinity or side-channel qualification.

- `static-execution`: explicit ordinary raw sessions for x86-64 SHA and
  AVX2 Keccak, or AArch64 SHA2/SHA-512/SHA3 with required NEON support.
- `runtime-execution`: low-level platform-proof boundary. Hosted applications
  normally use `brynja-crypto-cpu-std::execution`, not their own assertions.
- `hardened-execution`: separate secret-bearing sessions whose private
  source-declared permutation/compression scratch is cleared.
- Historical candidate sessions remain unadmitted; feature unification does
  not activate them. Repository evidence flags are not application APIs.

x86-64 SHA-512 and RISC-V Keccak have no operational instruction backend here.
RISC-V SHA candidates require exact Zknh instructions; generic RV64, RVV or
bit manipulation cannot substitute for them. No AVX-512 backend is provided.

## Safety and ownership

Static compilation is not runtime detection. Compatible CPUs, OS register
state, scheduling and VM migration are deployment preconditions. `!Send`/
`!Sync` does not prevent OS migration. No CPU probing, I/O, global registry,
foreign implementation or external assembly module is used here.

Authorities own health and generation; sessions borrow them. Startup tests
exercise actual kernels. Quarantine revokes sibling sessions; reports cannot
mint authority. Failure is owner-local, not a process-wide FIPS error latch.

Raw operations require `PublicData` markers. They record caller intent, not
proof of secrecy, and do not erase secret schedules or state. Do not use raw
ordinary kernels for keys, passwords, HMAC or KDF intermediates. Hardened
sessions are distinct and do not guarantee register, compiler-spill, cache,
dump, swap or abort-time erasure.

[Static execution](https://github.com/valkyoth/brynja/blob/main/docs/static-cpu-execution.md)
· [Hosted execution](https://github.com/valkyoth/brynja/blob/main/docs/hosted-cpu-execution.md)
· [Hardened Keccak](https://github.com/valkyoth/brynja/blob/main/docs/hardened-keccak-execution.md).
MIT OR Apache-2.0.

## Ordinary Keccak batching

Independent-state Keccak uses the separate default-off `keccak-batch` feature
and `keccak_batch::{Authority, Session, Kernel}` API. It processes four public
states on AVX2 or two on NEON, with no erasure or hash framing. Complete
SHA-3/SHAKE/cSHAKE batches live in `brynja-hash-sha3::batch`.
See the [Keccak batch contract](https://github.com/valkyoth/brynja/blob/main/docs/keccak-batch-execution.md).

## Ordinary SHA-512-family batching

Enable `sha512-batch` for `sha512_batch::{Authority, Session, Kernel}`.
Raw compression uses four fixed state/block slots (NEON uses the first two).
Use the SHA-2 leaf's `batch512` API for hashing, IVs, bit padding and digests.

This API is caller-classified public-data-only, not a declassification boundary,
and does not zeroize. Do not pass keys, passwords or secret-derived material.
Portable defaults are unchanged. A Cargo feature alone does not enable AVX2;
generic x86 builds remain portable/Unavailable. Static AVX2 requires
`-C target-feature=+avx,+avx2` on a supporting deployment. Hosted Arm NEON
relies on the documented OS ABI, not independent migration proof. No universal
speedup is promised. See the [batch contract](https://github.com/valkyoth/brynja/blob/main/docs/sha512-batch-execution.md).
