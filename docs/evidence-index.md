# Permanent Evidence Index

## Shared ASN.1 type model (v0.36.0)

[Clause mapping and offline package replay](../assurance/asn1-schema/README.md)
and [five-platform results](../assurance/asn1-schema/v0.36.0-platforms.tsv)
for normalized declarations. Codec and compiler evidence are separate.
For JIS C 6225:1979, see the [primary source and wire rules](assurance/der-registered-string-worklist.md#b1b--japanese-control-extension)
and [codec checks](VERIFICATION_STATUS.md#jis-c-62251979-control-extensions-v0360-candidate).

## Fp25519 arithmetic (v0.33.0, in development)

The [proof scope and archive replay](../release-notes/RELEASE_NOTES_0.33.0.md#what-the-arithmetic-proofs-cover)
cover the unpublished public-input field leaf, not X25519 or private keys.

## GHASH public API usability (v0.28.3 candidate)

[Packaged fixture, replay commands and results](../assurance/ghash-runtime-consumer/README.md)
for all 15 published GHASH cases, including the distinct native, emulated
and compile-only scopes.

## GHASH acceleration (v0.28.2)

The [route decisions, native observations and replay commands](assurance/ghash-acceleration.md)
distinguish functional admission from timing qualification. The [AWS follow-up protocol](assurance/ghash-pmull-order-control.md)
and [Discussion #4](https://github.com/valkyoth/brynja/discussions/4) preserve the original identical-input alarm.

## Portable GHASH archive acceptance (v0.28.1)

The [consumer and replay instructions](../assurance/ghash-public-api/README.md),
[runner](../scripts/ghash/check-packaged-api.py), and
[scoped results](VERIFICATION_RESULTS.md#ghash) bind package bytes, interfaces
and compiler endpoints. See [coverage and limits](VERIFICATION_STATUS.md#portable-ghash-package-acceptance-v0281).

## Portable GHASH development (v0.28.0)

- [Published GHASH intermediates and split tests](../crates/brynja-crypto/tests/ghash_vectors/nist.rs)
  and [field arithmetic and budget regressions](../crates/brynja-crypto/tests/ghash_field.rs).
- [Caller storage under Miri and ASan/LSan](assurance/ghash-lifecycle.md) and
  [first x86-64 host screen](assurance/ghash-portable-screen.md).
- [Scoped tracker entries](VERIFICATION_RESULTS.md#ghash) distinguish current
  executions from replay of historical timing data. No GCM or hardware qualification.

## HKDF development evidence (v0.26.0)

For the [v0.35.3 SHA-3 extension](assurance/hkdf-public-api.md#sha-3-coverage-and-limits),
see the [new compiled cleanup scope](assurance/hkdf-public-api.md#compiled-cleanup-v0353).
The older SHA-2 timing results below do not apply to SHA-3.

The live, scoped observations are in [verification results](VERIFICATION_RESULTS.md)
and [`verification/results.json`](../verification/results.json), with stable
definitions in [`verification/checks.toml`](../verification/checks.toml).
Inspect using `brynja-verify hkdf` or `brynja-verify legacy_hkdf`; these commands
run no tests. `show COMPONENT CHECK` gives provenance, scope and freshness.

- Modern tests: [`hkdf_derivation.rs`](../crates/brynja-crypto/tests/hkdf_derivation.rs),
  [`parameter_tests.rs`](../crates/brynja-crypto/src/hkdf/parameter_tests.rs),
  production-module doctests and private fault/cleanup tests.
- Legacy tests: [`derivation.rs`](../crates/brynja-legacy-hkdf/tests/derivation.rs),
  crate doctests and private fault/cleanup tests.
- Bounds proofs: [`assurance/hkdf-policy`](../assurance/hkdf-policy/src/lib.rs)
  imports the real production predicates; four modern harnesses and one legacy
  harness execute separately. No HMAC or complete derivation proof is claimed.
- Compiler configurations: host Rust 1.90.0 derivation, Rust 1.99.1 debug and
  optimized tests, plus Rust 1.90.0 Cortex-M compile-only registrations.
- Dynamic analysis: separate `asan-derivation`, `asan-fault-cleanup`,
  `miri-lifecycle` and `miri-fault-cleanup` registrations reuse existing tests
  for each family. See the [exact scope](#hkdf-dynamic-analysis-scope).
- Public-owner dispatch: `owner-dispatch` is separately registered for modern
  and legacy families. The [actual-type probes](../assurance/hkdf-owner-cleanup/src/lib.rs)
  and [bounded LLVM checker](../scripts/hkdf/hkdf_owner_codegen.py) track complete
  owned descriptors to core Drop on normal and recoverable-unwind paths, using
  Rust 1.90.0/1.99.1 x86_64 abort/unwind builds. Each build rejects twelve broken
  emitted-output controls. Core cleanup is delegated; operation scratch,
  derivation internals, whole-frame erasure and timing remain outside this check.
- Operation scratch: separate `operation-scratch` registrations analyze actual
  production Extract/Expand bodies and modern Expand-Label consumers without
  test instrumentation. Rust 1.90.0/1.99.1 x86_64 abort/unwind builds cover 24
  modern consumers and three legacy consumers. Named lifetimes must dispatch
  complete clearing of Extract's block, Expand's block/previous buffers and
  the modern label buffer before normal/error/recoverable-unwind exits.
  Each build rejects short clear, wrong pointer/callee, early return and
  post-clear write mutations for every scratch role (180 modern, 25 legacy),
  including the multipart expansion operation and the contiguous wrapper.
  The checker reuses the existing conservative HMAC scratch analysis without
  editing or rerunning HMAC checks. MIR/assembly presence checks identify
  artifacts; the flow analysis is LLVM-only. Core clearing and HMAC internals
  remain delegated premises, not newly proved callees. This is not an arbitrary
  LLVM verifier, whole-frame erasure or cross-target/timing qualification.
- Host timing diagnostic: `timing-screen` is separately registered for each
  family. The [synthetic fixture](../assurance/hkdf-timing/src/main.rs) and
  [strict population/oracle parser](../scripts/hkdf/hkdf_timing.py) compare
  fixed-zero and fixed-FF secrets at identical public lengths. The runner
  retains raw samples, compiler/binary identity, host and logical CPU; an alarm
  fails the check and must be investigated rather than retried to obtain a pass.

The [requirements/control mapping](security-controls.md#hkdf-development-contract-v0260)
and [threat boundary](threat-model.md#hkdf-composition-boundary-v0260-development)
describe what these observations do and do not establish. A current local pass
is not certification, independent review, a signed receipt or release approval.
Source/control changes invalidate only their declared dependants; documentation
edits do not require replaying unchanged cryptographic evidence.

### HKDF derivation invariant review

Local author review, 2026-11-01, of the same modern/legacy production sources
and the delegated core initialization guard, not an independent audit or a
symbolic proof of the complete derivation:

- Extract validates the exact HashLen destination before admission, passes
  salt/IKM to HMAC in the correct roles, and writes the complete secret tag
  before transferring initialized ownership. Absent salt uses HashLen zero
  bytes. Import instead checks input length at least HashLen and exact matching
  destination length; it does not establish entropy or pseudorandomness.
- Expand admits the public length before touching the destination. Zero output
  returns an empty owner without HMAC. At block `i`, the initialized prefix
  consists of the preceding output fragments; `remaining` is the requested
  length minus that prefix. The first block omits a previous tag, subsequent
  blocks consume the full previous HashLen tag, and every block appends `info`
  then the one-byte counter. Only the output fragment is truncated, never the
  chaining value. Checked subtraction and bounded counters prevent wrapping.
- The full previous tag is copied while its secret owner is still live. The
  two scratch guards remain responsible for their complete arrays. Core
  initialization checks each sequential write's extent and permits ownership
  transfer only after exact completion; errors/unwind retain its clearing
  guard. The existing PRK is shared-borrowed and never advanced or consumed by
  Expand, so faults cannot leave a persistent partial counter or chaining state.
- Expand-Label validates and encodes metadata before calling Expand. An output
  exceeding the selected hash's bound is still rejected before destination
  admission, and the encoded-label guard clears on that return. Label/context
  are used verbatim; no transcript hashing, TLS hash selection or key schedule
  is inferred. Legacy SHA-1 exposes no label operation.

This reasoning depends on the sealed digest widths and the existing HMAC/core
contracts. It does not prove those callees, machine-code erasure, entropy,
constant-time behavior or cleanup after forget/abort. Safe-borrow restrictions,
counter-255 vectors, fault tests and compiler dispatch checks are separate
supporting observations, not substitutes for independent review.

### HKDF dynamic analysis scope

The eight scoped registrations use installed `nightly-2026-09-11` on Linux
x86_64, locked/offline dependencies, no default features, and separate build
directories. They do not run historical hash/HMAC assessment campaigns.
All eight registrations have passing local executions on 2026-11-01; exact
timestamps, fingerprints and attempts remain in the tracker rather than being
inferred from this narrative.

- ASan/LSan runs the complete existing derivation harness (eight modern tests,
  six legacy tests) and all HKDF injected-fault tests (five modern, four legacy).
  Address instrumentation and leak detection are explicit, sanitizer failures
  are fatal, and the runner requires exact passed-test populations.
- Miri runs one exact disjoint-storage/Drop-during-unwind test and one exact
  fault test per family. Lifecycle tests also cover consuming explicit clearing,
  long imported PRKs, canaries, exported-copy exclusions, empty output and
  immediate storage reuse; modern coverage includes all six identities and
  their checked label helper. Modern fault coverage is SHA-256 TLS label expansion;
  legacy coverage is SHA-1 expansion with retained/reusable PRK. Both fault
  tests inject errors and unwinds at 22 composition boundaries of a three-block
  request, observing scratch clearing while storage remains live. This is not
  every algorithm, maximum output, Extract/import fault path or input under Miri.
- Miri retains its default validity checks. Its portable core transfer model
  does not execute native assembly. Neither sanitizer nor interpreter success
  proves whole-stack/register erasure, timing, or exhaustive correctness.

The first modern Miri fault execution passed its test but was rejected by the
runner because progress stderr split the expected test-name/`ok` line. That
failed attempt remains recorded. The binding now checks the selected name,
successful process exit, successful summary and exactly one passed test without
requiring stdout/stderr adjacency; the corrected binding was rerun. This was a
completion-signal fix, not a waived test failure or modified production code.
The expanded modern lifecycle test later exposed the same interleaving; both
lifecycle bindings now use the same non-adjacent completion contract, with the
original rejected execution retained and a regression against reintroducing it.

Registry regressions check all eight commands, dependency closures, exact test
counts and instrumentation, with negative controls for disabled sanitizers,
disabled Miri validation and zero-test acceptance. The shared owner tooling's
input declarations also include its new HKDF contract import. Old saved results
are not rewritten; affected tooling may become stale when next scanned.

### HKDF source-level side-channel review

Local author review, 2026-11-01, of modern `hkdf/derive.rs`,
`hkdf/parameters.rs`, and legacy `lib.rs`/`policy.rs` on the working tree based
on `efd5d9c300011b768d776ea99590531cb6e5ff33`. This is a source observation,
not a runner pass, independent assessment, statistical experiment or compiler
constant-time proof. It adds no claim about unchanged HMAC/hash internals.

| Operation | Decisions and indexing in the HKDF composition |
| --- | --- |
| Extract | Exact destination length, selected digest width, optional-salt presence and fallible HMAC/core status; IKM/salt contents are only passed to HMAC |
| Import | Input/destination lengths and core initialization status; input bytes are copied without content comparison |
| Expand | Public output length, block counter, remaining byte count and fallible HMAC/core status; PRK/chaining/output contents do not select branches or indices |
| Expand-Label | Public field lengths, output length and sequential encoding; label/context contents are copied verbatim, not parsed or compared |

Lengths, algorithm identity, salt presence and call/error shape are not hidden.
The test-only populated-scratch inspection branches on byte values, but is
guarded by `cfg(test)` and absent from the production artifact fixtures.
Long imported PRKs may trigger HMAC key normalization; input lengths and
normalization behavior remain visible. Delegated HMAC/core error and timing
behavior must retain their own contracts; this review does not prove them.
The public `Tls13Label` metadata type is Debug/Copy and is not a secret owner:
callers must not treat it as protected storage for secret context bytes.

Work scales with salt/IKM/import/info lengths and requested block count; Expand
rehashes `info` and initializes HMAC for each block. No input work quota or
constant wall-time promise is made. The bounded timing observations below
supplement this source review; they do not close machine-code secret-flow,
other-architecture or independent review.

### HKDF host timing observations

Author-operated diagnostic, 2026-11-01, working tree based on
`efd5d9c300011b768d776ea99590531cb6e5ff33`, Linux x86_64 logical CPU 0,
Rust 1.99.1 (`58cf8f9c35b355199727627d07ae34a4e2846d67`), LLVM 23.1.1.
The isolated fixture uses release optimization, fat LTO, one codegen unit,
overflow checks and panic=abort. Modern and legacy are separate feature builds;
neither runs an existing hash/HMAC campaign.

Each campaign has 32 discarded warmup pairs and 512 measured pairs (256 AB,
256 BA), with four complete requests in each measurement. Input preparation
and stdout I/O are outside measurement; PRK import/admission, output exposure
to `black_box`, and owner destruction are inside. Expand derives three blocks
with a partial final block (`2 * HashLen + 7` bytes), not maximum-length output.
This measures full requests, not isolated reusable-PRK Expand latency.

The six modern identities each cover IKM-value variation with fixed 32-byte
salt, 200-byte salt-value variation with fixed IKM, 200-byte PRK import,
HashLen/200-byte PRK expansion, and TLS label expansion. Legacy SHA-1 covers
the same five non-label cases. Public lengths and metadata are identical
within each pair. Both classes of every operation must match the independent
Python HMAC-based oracle before measurements run; RFC 5869 A.1 separately
pins that oracle's expansion recurrence.

| Family | Campaigns | Alarms at absolute paired-t >= 10 | Largest absolute paired-t | Completed (UTC) |
| --- | ---: | ---: | ---: | --- |
| Modern SHA-2 | 36 | 0 | 4.648 | 2026-11-01T18:52:31.648848695Z |
| Legacy SHA-1 | 5 | 0 | 1.550 | 2026-11-01T18:52:50.070370891Z |

Raw logs are local runner artifacts (not authenticated or committed receipts):

- Modern: `verification/.runner/logs/2-1793559147384362646.log`, SHA-256
  `3e54440eff16defb48aea1657b0af04aa461b551e20ba96a981af143653c6bae`.
- Legacy: `verification/.runner/logs/2-1793559168114526742.log`, SHA-256
  `5427f16629fb50aa36d7bf7e663b5e3620d0921d1d93335c367a3f2860e89db7`.

Eight parser/oracle regressions reject missing/reordered/duplicated identities,
corrupt preflight outputs, invalid measurement values and obvious timing alarms,
including constant nonzero differences with zero variance. Registry regressions
require the exact population/completion signals and source closures.

Zero alarms is only this finite screen's outcome. Two fixed patterns are not a
randomized secret population; the coarse alarm threshold is not a security
acceptance threshold. Clock quantization (especially short import measurements),
shared-host noise, deterministic order, cache history and false negatives remain
limitations. There is no power/cache/EM assessment, cross-machine or compiler
matrix timing claim, formal constant-time proof, independent review or release
approval. The check must not be used to certify underlying HMAC/hash primitives.

### Initial HKDF artifact inspection

Local manual diagnostic, 2026-11-01, on the uncommitted HKDF working tree based
on `efd5d9c300011b768d776ea99590531cb6e5ff33`. These commands compiled existing
integration harnesses; they did not execute them or record a new runner pass:

```sh
cargo +1.99.1 rustc --locked --offline --release -p brynja-crypto --no-default-features --test hkdf_derivation -- --emit=mir,llvm-ir,asm
cargo +1.99.1 rustc --locked --offline --release -p brynja-legacy-hkdf --no-default-features --test derivation -- --emit=mir,llvm-ir,asm
```

Compiler: rustc `58cf8f9c35b355199727627d07ae34a4e2846d67`, LLVM 23.1.1,
`x86_64-unknown-linux-gnu`. Workspace release optimization is used, but these
test harnesses support unwind; this is not an inspection of the normal
panic-abort build. The library instantiations do not enable private `cfg(test)`
fault instrumentation.

- Modern LLVM IR contains Extract and Expand instantiations for all six SHA-2
  identities and a separate SHA-256 Expand-Label body. Detailed inspection of
  SHA-512/224 Expand found two 64-byte scratch regions cleared on normal, error
  and unwind exits, with the admitted destination also cleared on failure.
- SHA-256 Expand-Label retains clearing of its 514-byte encoding scratch on
  normal and unwind exits. Legacy Expand retains two 20-byte scratch regions
  and error/unwind cleanup of both plus the admitted destination.
- The modern assembly's `zeroize_region_volatile` routine contains byte-zero
  stores and the compiler memory barrier. LLVM IR also contains compiler-created
  HMAC state copies; named-region cleanup is not erasure of every copy or spill.

The local LLVM artifacts were
`target/release/deps/hkdf_derivation-bc0046e6d54f7b5c.ll` (SHA-256
`1700864c8ea635973f29ead01d6be7015fb335f27ad59f55d20b4979d1213e6e`)
and `target/release/deps/derivation-4d657902d4de8a2f.ll` (SHA-256
`4f0d685e35f208ff708ec8edf97540a6fbc402b5343e75e04532a2fb0d45d01a`).
These ignored build artifacts may be replaced by later builds; their hashes
identify this observation, not authenticated or durable execution receipts.
This manual inspection did not establish complete control-flow/taint or timing
assessment, cross-target qualification or independent review. The subsequently
registered public-owner dispatch checks above have a narrower, explicit scope.

## Earlier evidence narratives

Status: v0.20.0 published; milestones through v0.24.33 signed. v0.24.34 implements [impact-selected verification](focused-assurance.md) and [hardened SHA-2 execution](sha2-hardened-execution.md). Local acceptance is complete; exceptional pentest and fresh native Arm/Mac evidence remain pending. No publication, independent verification or FIPS validation is claimed.

General SHA-512/t admission is in [the contract](sha512-t-contract.md) and
`requirements/sha512-t-contract.toml`; its exhaustive parameter/model tests are
not actual general digest, cleanup or native evidence. v0.24.25 separately adds
Rust parameter/digest-value tests and an all-510 IV oracle in `scripts/sha2`,
plus the downstream `assurance/general-sha512-t` no_std consumer. v0.24.26 adds a 4,590-case all-parameter digest oracle, ordinary/hardened
hashing, typed secret output, ownership misuse and emitted cleanup checks.
v0.24.27 adds the [lifecycle inventory](sha512-t-lifecycle.md), all-width
destination tests and debug/release live-storage destructor mutation evidence.
v0.24.28 freezes [package-external acceptance](sha512-t-public-acceptance.md)
over all parameters, output routes and bounded malformed-input controls.
See the [candidate report](../security/pentest/v0.24.28.md) for actual coverage.
v0.24.29 adds [final scalar work/resource/performance evidence](sha512-t-final-evidence.md)
and its [exceptional review record](../security/pentest/v0.24.29.md). This includes
an exact-source local artifact, real shortened-round mutants and bounded hosted
profiling, not CPU admission, a total-stack bound or a constant-time proof.

The [v0.24.29 native archive](../assurance/sha512-t-observations/v0.24.29/README.md)
preserves exact-source Apple M2 and AWS Arm JSON, both with all 510 t and 4590
cases in debug/release plus normal-build and quarantine rejection. These are
operator/project-owned observations, not independently authenticated evidence,
FIPS validation, hardened acceleration or a general native support approval.

The [v0.24.24 pentest report](../security/pentest/v0.24.24.md) records the
owner-supplied assessment of `b73ea22173ef` and local release verification.
The [v0.24.25 report](../security/pentest/v0.24.25.md) records the previous
owner-supplied green retest and distinguishes completed checks from pending
release work; it does not establish independent cryptographic verification.

This index identifies durable review evidence. A generated artifact is valid
only while its source, policy, checksum, generator, and verifier remain
consistent in the same commit.

| Evidence | Authority or scope | Enforcement |
| --- | --- | --- |
| `assurance/legacy-hash-final`, `scripts/legacy-hash/final-reviewed.toml`, `docs/legacy-hash-final-acceptance.md` | v0.24.23 ordinary/hardened legacy completion, not collision security or CPU admission | Byte-identical v0.24.20 consumer plus 160 batch/mask cases, output lifecycle/unwind, host required-mode rejection, compiler/no_std, focused Miri and sanitizer checks; original committed MD5 observations and unchanged-source snapshots; SHA-1 raw captures unavailable, historical signed review only |
| `scripts/release/checkpoints.toml`, `scripts/release/checkpoint_tests.py` | Reviewed fifth-minor closing patches, first v0.25.2 and v0.30.2 | Shared plan/publisher classification, historical checkpoint preservation, early-publication rejection, complete cumulative ranges and explicit exceptions; later-added patches never move a checkpoint implicitly |
| `assurance/sha1-cpu-public-api`, `scripts/sha1`, `security/sha1-cpu-admissions.toml`, `security/pentest/v0.24.21.md` | v0.24.21 isolated SHA-1 instruction candidates and optional host adapter | Frozen/NIST and arbitrary-state differential replay, native AMD/Intel/M2 Pro/AWS Arm observations and supplemental Arm/32-bit x86 QEMU, endpoint code generation, Miri failure model/admission rejection, ASan, packaged consumers and 35 policy mutations; exceptional retest of f03a68a passed; all four source-bound native dispositions reviewed as self-attested correctness evidence; candidates remain unadmitted and hardened SHA-1 portable; no authenticated provenance, migration, side-channel or accelerated cleanup approval |
| `assurance/legacy-hash-public-api`, `scripts/legacy-hash/legacy-reviewed.toml` | v0.24.20 frozen portable ordinary/hardened byte/bit SHA-1 and MD5 consumer; still collision-broken and In progress | Forty independently recomputed digests, actual package replay, compiler-positive-controlled non-admission, corpus/archive mutations, twelve Rust lanes, no_std, bounded Miri and ASan; no production algorithm change or backend admission |
| `scripts/zeroization/{miri_scope,scope_inputs}.py`, `docs/focused-assurance.md` | Semantic impact selection from signed baseline, including dirty/deleted/untracked candidates | Positive/broken lock-graph, manifest, digest-map, runner, baseline and execution tests; full changed-owner/dependent groups, unchanged-owner smoke, all full groups at public checkpoints |
| `rfc/SOURCES`, `rfc/SHA256SUMS`, `rfc/rfc*.txt` | Exact RFC Editor source bytes and reviewed roles | `scripts/standards/verify-rfcs.sh` |
| `references/LOCAL_SOURCES`, `references/LOCAL_SHA256SUMS` | Local-only NIST, ITU, and RISC-V authority bytes and roles | `scripts/standards/verify-local-references.sh` |
| `standards/source-policy.toml` | Lifecycle, domain, milestone, registry, closure-exclusion, admission, independent hash-pin, and pin-provenance policy | `scripts/standards/check-standards-ledger.py` |
| `standards/snapshots/rfc-index.json` | RFC status and update/obsolescence relationships | Checksum lock, ledger checker, and networked release drift check |
| `standards/snapshots/iana/*.xml` | Exact official registry state | XML identity, checksum lock, ledger checker, and networked release drift check |
| `standards/ERRATA.json` | Complete locked-RFC errata inventory and reviewed disposition | Ledger checker and networked release drift check |
| `standards/source-ledger.json` | Deterministic joined inventory of every admitted authority and owner | Byte-for-byte regeneration and 28 positive/broken-fixture tests |
| `standards/surface-policy.json` | Reviewed dispositions and ownership for semantic surfaces, complete IANA collections, nested registries, and exact entry overrides | Schema, source, owner, target, uniqueness, completeness, and override validation |
| `standards/transport-surfaces/*.toml` | Sixty-four reviewed TLS, DTLS, and QUIC-TLS implementation-milestone surfaces | Exact ledger binding, stable requirement identity, owner, source, target, and uniqueness validation |
| `standards/protocol-surfaces.json` | Deterministic classification of 4,456 semantic and registry surfaces | Byte-for-byte regeneration and 30 positive/broken-fixture tests |
| `standards/protocol-surface-coverage.md` | Human-readable disposition, kind, and domain counts | Generated and byte-compared with the machine register |
| `crates/brynja-core/src/{alert,close,error,exhaustion,provider,version}.rs` | v0.5.0 allocation-free alert, outcome, and failure domains | Rust type privacy, no formatting traits, fixed-work constructors, Clippy, `no_std`, integration tests, and compile-fail doctests |
| `crates/brynja-core/src/{numeric,quantity,sequence,budget}.rs`, `crates/brynja-core/tests/{bounded_domains,budgets}.rs` | v0.6.0 checked bounded integers, counts, lengths, sequences, epochs, and immutable resource/work budgets | Exhaustive small-domain operation matrices, zero/exact/overflow/underflow/exhaustion boundaries, pointer-width checks, every-domain duplicate and incomplete assignment rejection, positional-constructor rejection, safe valueless-error diagnostics, no-mutation and representation tests, Clippy, `no_std`, and compile-fail doctests |
| `crates/brynja-core/src/read.rs`, `crates/brynja-core/tests/read_cursor.rs` | v0.7.0 protocol-neutral borrowed input consumption | Exact dynamic/typed/array reads, every-position and every-length matrices, truncation at every composite-read byte, every trailing suffix, end-offset overflow, zero-length boundaries, failure no-mutation, explicit debug-build position invariants, borrow identity, compact storage, no indexing, `no_std`, and compile-fail lifetime/clone/formatting tests |
| `crates/brynja-core/src/write.rs`, `crates/brynja-core/tests/write_cursor.rs` | v0.8.0 protocol-neutral transactional caller-buffer output | Complete-range single-slice/repeated-byte and aggregate-part preflight, debug-asserted post-preflight range invariants with fail-closed release fallbacks, every-position and request matrix, whole-buffer sentinel preservation on failure, ordering, overflow, zero-length, empty-output, exact completion, exclusive borrow, output identity, compact storage, no indexing, `no_std`, and compile-fail alias/clone/formatting tests |
| `crates/brynja-core/src/{arena_domain,workspace}.rs`, `crates/brynja-core/tests/workspace.rs` | v0.9.0 exact caller-owned workspace partition and monotonic arena allocation | Named single-assignment five-domain layout, exact checked aggregate and backing length, safe fixed-order slice splitting, sealed zero-sized compile-time domain identities, named simultaneous disjoint borrows, monotonic complete-range allocation, per-arena capacity/used/remaining/high-water/count telemetry, every-domain duplicate/omission rejection, exhaustive small-layout and every-position/request matrices, overflow/exhaustion/zero-length/sentinel/pointer-identity/isolation/representation/value-free-error tests, `no_std`, no indexing, and compile-fail alias/domain-swap/formatting tests |
| `crates/brynja-core/src/{secret,secret_destruction}.rs`, `crates/brynja-core/tests/secret_lifecycle.rs` | v0.10.0 abstract secret lifetime and destruction-duty contract | Exact complete-initialization transition, every partial and early-exit boundary, replacement/obsolescence/drop, all-target cleanup attempts, single-consumption completion, returned explicit failures, mandatory failed-Drop handler notification in both lifecycle phases, secret-free errors, no concrete byte backing, `no_std`, no allocation, and compile-fail clone/format tests |
| `crates/brynja-core/src/{secret_memory,secret_memory_volatile}.rs`, `crates/brynja-core/tests/secret_memory.rs` | v0.11.0 affine owned-region zeroization | Clear-before-initialization, every complete and incomplete boundary, failure-atomic writes, read admission only after exact completion, explicit and Drop clearing, closed errors, exclusive borrow, no cloning/formatting, `no_std`, and direct complete-region tests |
| `crates/brynja-core/src/constant_time`, `crates/brynja-core/tests/constant_time.rs`, `scripts/{constant_time_policy,check-constant-time,test-constant-time}.py` | v0.12.0 fixed-width constant-time foundation | Private normalized one-byte decision and mask values, unsigned-word and compile-time-array equality/selection/swap, one named declassification, explicit compiler barrier, exhaustive byte-pair and mismatch-position tests, compile-fail API checks, hash-locked source inventory, and fourteen broken fixtures |
| `assurance/constant-time-matrix.toml`, `assurance/constant-time-codegen`, `scripts/{constant_time_codegen,constant_time_evidence,check-constant-time-evidence,test-constant-time-evidence,test-constant-time-codegen}.py`, `scripts/constant-time/check-constant-time-codegen.sh` | v0.12.0 optimized emitted-code evidence | Equality, selection, and swap witnesses for all six unsigned widths plus fixed public 32-byte arrays and the barrier; per-function target-specific branch inspection; canonical RV32 argument-register aliases; all eighteen RV32 conditional forms; direct Choice-register branch and secret-address rejection; forbidden variable-work/panic calls; two compiler fences and an optimization barrier; eleven stable compilers; nine targets; exact CI/local-gate binding; six matrix/binding and ten focused assembly broken fixtures; explicitly not formal proof, machine-code disassembly, statistical timing evidence, or a microarchitectural guarantee |
| `security/pentest/v0.12.0.md` | v0.12.0 exceptional constant-time assessment | One High RV32 secret-dependent-branch finding and two Medium assurance-scanner bypasses; exact signed third candidate `7ce43fffdf81a349c7c44aae33b229d077d4512d` passed repository-owner retest with PASS/PASS and zero open findings; signed tag v0.12.0 exists and no crates.io publication was selected |
| `crates/brynja-core/src/provider{,_capability,_contract,_request}.rs`, `crates/brynja-core/tests/provider_contract.rs`, `scripts/{provider_contract_policy,check-provider-contract,test-provider-contract}.py` | v0.13.0 provider authority foundation | Nineteen independent operations with separate MAC generation/verification, immutable capability snapshots, named transactional installation, frozen limits and destruction duties, opaque exact-operation handles, exact installed-provider retention, bounded version-neutral immutable requests, no request-side results, verification byte-output prohibition, monotonic provider-owned work charging, nine behavioral test groups, six compile-fail examples, exact source hashes, and seventeen broken fixtures; no provider effect, registry, fallback, algorithm, upstream platform dependency, pending lifecycle, or FIPS claim |
| `security/pentest/v0.13.0.md` | v0.13.0 voluntary provider-authority assessment | Three High findings cover forged request-side completion, provider detachment, and combined MAC authority; one Medium finding covers caller-supplied work claims. All four were remediated, and the repository-owner retest of the exact signed candidate passed with zero open findings |
| `crates/brynja-core/src/backend{,_instance,_session,_kat,_dispatch,_execution}.rs`, `crates/brynja-core/src/backend_{session,security}_tests.rs`, `scripts/{backend_contract_policy,check-backend-contract,test-backend-contract}.py` | v0.13.1 CPU-backend capability and dispatch contract | Sealed scalar, x86, AArch64, RISC-V and validated-module identities; exact feature and operation profiles; four explicit policies; opaque measured-artifact/environment identity; exact-session and exact-instance KAT evidence; caller-owned no-atomics health generations; permanent quarantine; runtime invalidation; thread-bound active and exact-operation dispatch tokens; exact-session CPU leases; sealed CPU-context, migration-excluding guard, and kernel traits; CPU/hart, migration-generation, complete-feature and OS/architecture-state revalidation; post-callback logical revalidation; direct guarded kernel execution without an application closure; explicit opportunistic fallback; thirteen behavior groups, eleven compile-fail examples, exact source hashes, and twenty-three broken fixtures; no public instance/lease/context/guard/kernel constructor, probe, ISA code, unsafe boundary, global state, executable backend implementation, performance claim, FIPS approval, or crates.io publication |
| `security/pentest/v0.13.1.md` | v0.13.1 exceptional CPU-backend assessment | Three High findings cover cross-instance KAT/approval replay, CPU migration after feature admission, and the remaining callback/closure TOCTOU window; all were remediated, and repository-owner retest of exact signed final candidate `738d21227d9681299d7464d9df360cf49cac8cca` passed with zero open findings |
| `crates/brynja-crypto-cpu`, `crates/brynja-crypto-cpu-std`, `security/cpu-acceleration-boundary.toml`, `docs/riscv-sha256-acceleration.md`, `scripts/{cpu_boundary_policy,check-cpu-boundary,test-cpu-boundary}.py`, `scripts/check-sha256-cpu-{codegen,qemu}.sh` | v0.22.1-v0.23.3 SHA-2 CPU candidates and low-level boundary | Zero-dependency `no_std` x86_64 SHA, AArch64 SHA2/SHA-512, and RV64 Zknh SHA-256/SHA-512 candidates; scalar-owned streaming semantics; static selection; direct KAT; caller-owned health generation and permanent quarantine; separate opt-in x86/AArch64 std detector with RISC-V auto-detection disabled, actual-backend reporting, opportunistic fallback and fail-closed required mode; exact source/policy hashes, ISA/ABI bundles, compiler-endpoint instruction checks, supplemental AArch64 and RISC-V QEMU differential execution, exact-commit non-authorizing AMD/Intel/M2/AWS-Arm observations, graph/FIPS isolation, 500-line limit, positive validation and broken fixtures; zero admitted backend pending complete authenticated evidence, and no register-erasure, independent-review or FIPS claim |
| `docs/riscv-native-host-inventory.md` | Sanitized `riscv64-cloud` capability preflight | Eight-hart common ISA intersection, heterogeneous suffix observation, OS/ABI, capacity, Rust 1.97.1 location, supported generic vector/bit-manipulation features, and explicit absence of scalar/vector SHA, AES, SM, GCM-vector, and entropy extensions; no endpoint, credential, candidate execution, authentication, performance, side-channel, or admission claim |
| `docs/POST_1_0_RISCV_QUALIFICATION_PLAN.md` | Post-v1.0.0 community RISC-V hardware-coverage campaign | Exact-feature hardware-needs matrix, privacy-preserving reproducible capture route, supplemental QEMU/codegen boundary, candidate-observation review, authenticated admission separation, and scalar fallback; no community report, emulator result, product name, or single machine creates a backend, performance, side-channel, independent-review, or FIPS claim |
| `security/pentest/v0.13.2.md` | v0.13.2 exceptional CPU-boundary assessment | One High fail-open source-admission finding and one Medium policy-integrity finding are remediated through independent source/policy anchors, real declaration checks, complete exact semantic comparisons, and adversarial fixtures; repository-owner retest of exact signed remediation candidate `2fa60d05d8c4472426cdb979243f53e2e959c231` passed with PASS/PASS and zero open findings |
| `assurance/cpu-evidence-policy.toml`, `security/cpu-backend-admissions.toml`, `assurance/cpu-evidence-ledger.json`, `assurance/cpu-admission-fixture`, `scripts/{cpu_evidence_schema,cpu_evidence_policy,cpu_evidence_fixture_tests,cpu_evidence_run,check-cpu-evidence,test-cpu-evidence,test-cpu-evidence-runner,validate-cpu-evidence,validate-cpu-evidence-run,manage-cpu-evidence}.py`, `scripts/{check-cpu-admission-fixture,capture-sha256-cpu-native,check-sha256-assembly-instruction}.sh` | v0.13.3 native CPU evidence contract updated through v0.23.3 | Exact schema and hashes for CPU/firmware, OS/compiler/flags, runner, measured binary, workload, result and machine-readable artifacts; repository-wide LF checkout; signed-64-bit-only JSON; exact backend ABI/operating-state binding; five native and three supplemental QEMU lanes; thirteen harnesses; bounded freshness, manifest count, sample/noise/order/speedup/size/cold-start rules; deterministic zero-admission ledger naming five implemented SHA-2 candidates and ten unadmitted dispositions; detached clean-commit local/SSH execution with persistent state, exact remote checkout, transferable M2 bundles and local checksum/transcript/lane validation; exact ELF, Mach-O, and RISC-V SHA instruction syntax checks; candidate/native claims forbidden without an admitted trusted-runner verifier; std/no_std/no-atomics scalar/mock behavior and OS-less checks; 55 formal-schema plus ten detached-runner broken fixtures; no admitted backend, authenticated native result, performance or side-channel claim, independent review, or FIPS approval |
| `security/pentest/v0.13.3.md` | v0.13.3 voluntary CPU-evidence assessment | Two High findings covering self-asserted evidence authorization and missing exact ISA operating-state validation passed first remediation retest; the resulting Low oversized-JSON-integer traceback was remediated through bounded parsing, and repository-owner retest of exact signed second remediation candidate `1f08ca0fd9be6bf1995a22a9ca806addc17641e0` passed with PASS/PASS and zero open findings |
| `security/pentest/v0.22.1.md` | v0.22.1 exceptional SHA-256 acceleration assessment | Repository-owner assessment and final retest of exact signed candidate `7d6dc573d8aaf049085d4bc4007642ee3b9ed82f` passed with `PASS`/`PASS` and zero open findings; private AMD, Intel, Apple M2, and AWS Arm observations validate candidate execution and emitted SHA instructions but remain non-authorizing, with authenticated runner, CPU-migration, performance, side-channel, independent-review, and FIPS blockers explicit |
| `security/pentest/v0.22.2.md` | v0.22.2 exceptional RV64 Zknh assessment | Repository-owner assessment of exact signed implementation candidate `6d79f06ab22f8f3511ae0ff7fb01cdcf5d45f15b` and documentation through `a0b0acfd38e4365678bbd3e77c69f9417ce6c906` passed with `PASS`/`PASS`, zero open Critical, High, or Medium findings, and no remediation; QEMU/codegen-only status, absent native Zknh hardware, zero admission, no erasure, independent-review, or FIPS claim remain explicit |
| `assurance/sha256-public-api`, `scripts/{sha256_public_api,check-sha256-public-api,test-sha256-public-api}.py` | v0.22.3 public SHA-256 usability acceptance | Standalone public-only `no_std` consumer for leaf and facade APIs; six authoritative empty/text/binary/file-like/multi-block/million-byte cases; one-shot and irregular streaming; scalar and explicit zero-admission backend accounting; deterministic public length-exhaustion preflight; safely extracted version-only packaged-crate installation from an isolated exact four-crate offline workspace with an empty Cargo home; Rust 1.90.0 through 1.98.0 and promised target wiring; reviewed hashes; executable corruption, export, backend-reporting, exhaustion, feature, and package-content negative fixtures; no accelerated admission, independent verification, FIPS validation, new algorithm, or publication claim |
| `security/pentest/v0.22.3.md` | Voluntary v0.22.3 public SHA-256 usability assessment | Repository-owner assessment and retest through exact signed implementation and CI-correction candidate `399c9e7c5092d755dfbc22a3adf5500f85a8877e` passed with `PASS`/`PASS`, zero open findings, and no cryptographic source remediation; ordinary-state erasure, accelerated admission, independent-review, FIPS-validation, and scheduled v0.25.2 cumulative-review restrictions remain explicit |
| `crates/brynja-hash-sha2/src/sha224.rs`, `crates/brynja-hash-sha2/tests/sha224.rs`, `scripts/{sha256_policy,check-sha256,test-sha256}.py` | v0.23.0 complete portable SHA-224 | Distinct FIPS 180-4 IV and exact 28-byte digest; allocation-free `no_std` one-shot, streaming, checked-length, consuming-finalization and trait APIs; NIST CAVP short and Monte Carlo evidence, FIPS long and million-byte examples, every 55/56/63/64/65-byte boundary, every two-part split and fixed chunk width, negative truncated-SHA-256 distinction, four shared SHA-224/SHA-256 Kani bounds, exact source hashes, and adversarial policy fixtures; no acceleration, secret-state erasure, independent review, FIPS 140-3 validation, or v0.23.0 publication claim |
| `security/pentest/v0.23.0.md` | Exceptional v0.23.0 portable SHA-224 assessment | Repository-owner assessment and retest of exact signed implementation candidate `8877bda1e697db98e77637d82bdc0d0d6ecad237` passed with `PASS`/`PASS`, zero open findings, and no remediation; ordinary-state erasure, absent SHA-224 acceleration, independent-review, FIPS-validation, zero-publication, and scheduled v0.25.2 cumulative-review restrictions remain explicit |
| `crates/brynja-hash-sha2/src/{compress64,sha512_state,sha384,sha512}.rs`, `crates/brynja-hash-sha2/tests/{sha384,sha512}.rs`, `scripts/{sha256_policy,check-sha256,test-sha256}.py` | v0.23.1 complete portable SHA-384 and SHA-512 | One private exact 80-round u64 compression owner; distinct FIPS 180-4 IVs and 48-byte/64-byte digests; allocation-free `no_std` one-shot, streaming, checked-u128-length, consuming-finalization and trait APIs; NIST CAVP short and Monte Carlo evidence, FIPS long and million-byte examples, every 111/112/127/128/129-byte boundary, every two-part split and fixed chunk width, negative truncated-SHA-512 distinction, six cumulative Kani bounds, exact source hashes, Miri, AddressSanitizer, and adversarial policy fixtures; no acceleration, secret-state erasure, independent review, FIPS 140-3 validation, or v0.23.1 publication claim |
| `security/pentest/v0.23.1.md` | Exceptional v0.23.1 portable SHA-384/SHA-512 assessment | Repository-owner assessment of exact signed implementation candidate `22c1dcdc7594a34bc14b53b42d1d56f7aa66047b` passed with `PASS`/`PASS`, zero open findings, and no remediation; ordinary-state erasure, absent acceleration and truncated variants, independent-review, FIPS-validation, zero-publication, and scheduled v0.25.2 cumulative-review restrictions remain explicit |
| `crates/brynja-hash-sha2/src/{sha512_t,sha512_224,sha512_256}.rs`, `crates/brynja-hash-sha2/tests/{sha512_224,sha512_256}.rs`, `scripts/{sha256_policy,check-sha256,test-sha256}.py` | v0.23.2 complete portable SHA-512/224 and SHA-512/256 | Distinct named states, errors, exact 28-byte/32-byte digests, one-shot and common-trait APIs over the shared 64-bit foundation; exact FIPS 180-4 SHA-512/t mask and label derivation proven equal to both normative IVs; NIST CAVP short, 1,816-bit long and Monte Carlo evidence, million-byte cases, every critical padding boundary, every two-part split and fixed chunk width, exact exhaustion, negative ordinary-SHA-512 truncation tests, exact source hashes and adversarial fixtures; no complete-family acceleration, secret-state erasure, independent review, FIPS 140-3 validation, or v0.23.2 publication claim |
| `security/pentest/v0.23.2.md` | Exceptional v0.23.2 portable SHA-512/224 and SHA-512/256 assessment | Repository-owner assessment of exact signed implementation candidate `0129013eaae7ee3f1cd2ca5cf9671b8ea5834165` passed with `PASS`/`PASS`, zero open findings, and no remediation; ordinary-state erasure, absent complete-family acceleration and packaged acceptance, independent-review, FIPS-validation, zero-publication, and scheduled v0.25.2 cumulative-review restrictions remain explicit |
| `crates/brynja-crypto-cpu/src/{sha512,sha512_schedule,aarch64_sha2,riscv64_zknh}.rs`, `crates/brynja-hash-sha2/src/{sha224,sha384,sha512,sha512_224,sha512_256,sha512_state}.rs`, `crates/brynja-hash-sha2/tests/sha2_accelerated.rs`, `security/cpu-acceleration-boundary.toml`, `scripts/{cpu_boundary_policy,check-cpu-boundary,test-cpu-boundary,sha2_reviewed_hashes}.py`, `scripts/{check-sha256-cpu-codegen,check-sha256-cpu-qemu}.sh` | v0.23.3 complete SHA-2 CPU candidate surface | SHA-224 reuse of all three SHA-256-family kernels; static direct-KAT AArch64 SHA-512 and RV64 Zknh SHA-512 candidates for all four 64-bit identities; forced padding, chunking and scalar differential evidence under AArch64 and RISC-V QEMU; emitted SHA-512 instruction checks on compiler endpoints; exact-commit native correctness and SHA-512 instruction observations on M2/AWS Arm plus SHA-256-family AMD/Intel observations; explicit x86 SHA-512 scalar-only decision; five candidates remain unadmitted with authenticated provenance, native performance, migration, side-channel, independent-review, register-erasure and FIPS-validation evidence pending |
| `security/pentest/v0.23.3.md`, `security/cpu-backend-admissions.toml`, `assurance/cpu-evidence-ledger.json` | Exceptional v0.23.3 assessment and native candidate disposition | Exact signed implementation candidate `61d8e829b54a1ac87d38c6bc4509e4e7a43e3ef0` passed with `PASS`/`PASS` and zero open findings; private checksum-validated AMD, Intel, M2 and AWS Arm observations passed, the RISC-V host remains non-qualifying, all five candidates remain unadmitted, and no authenticated provenance, performance, migration, side-channel, independent-review or FIPS claim is made |
| `assurance/sha2-public-api`, `scripts/{sha2_public_api,check-sha2-public-api,test-sha2-public-api}.py` | v0.23.4 complete SHA-2 public usability acceptance | Standalone public-only `no_std` consumer for all six leaf and facade APIs; 30 one-shot and 36 irregular-streaming expectations over empty, text, binary, multi-block, million-byte and file-like inputs; exact identities, widths, exhaustion, implementation status, and five-candidate accounting; safely extracted exact 15-package offline archive closure with version-only dependencies and an empty Cargo home; Rust 1.90.0 through 1.98.0 and promised target wiring; adversarial per-algorithm digest, API, documentation, width, backend, feature, and package-content fixtures; no accelerated admission, independent verification, FIPS validation, secret-state erasure, new algorithm, or publication claim |
| `security/pentest/v0.23.4.md` | Voluntary v0.23.4 complete SHA-2 public-usability assessment | Repository-owner assessment of exact signed implementation candidate `7864a8f3a8766d16fc9bb2ea89893351f29aa842` records `PASS`/`PASS`, zero open findings, and no remediation; CPU admission, secret-state erasure, independent-review, FIPS-validation, zero-publication, and scheduled v0.25.2 cumulative-review restrictions remain explicit |
| `crates/brynja-hash-sha3`, `scripts/sha3/{sha3_policy,sha3_reviewed_hashes,check-sha3,test-sha3,check-sha3-differential}.py`, `assurance/sha3-differential` | v0.24.0 complete portable SHA3-224 and SHA3-256 | One private safe-Rust Keccak-f[1600] owner; distinct 144-byte/136-byte rates, exact FIPS 202 SHA-3 suffix and padding, 28-byte/32-byte digests, allocation-free `no_std` one-shot, streaming, checked-u128-length, consuming-finalization and trait APIs; official zero-bit and 1,600-bit examples, text and million-byte values, exact rate boundaries, every bounded two-part partition, raw-Keccak domain-separation negatives, a 328-message Python-hashlib differential corpus, two Kani bounds, focused Miri, complete unit/integration AddressSanitizer, exact reviewed hashes, and 17 mutation fixtures; no SHA3-384, SHA3-512, SHAKE, raw public permutation, acceleration, secret-state erasure, independent review, FIPS validation, or publication claim |
| `crates/brynja-hash-sha3/src/{sha3_384,sha3_512,digest,error,lib}.rs`, `crates/brynja-hash-sha3/tests/{sha3_384,sha3_512}.rs`, `scripts/sha3`, `assurance/sha3-differential` | v0.24.1 complete portable SHA3-384 and SHA3-512 | Distinct 104-byte/72-byte rates and 48-byte/64-byte outputs over the unchanged private sponge owner; allocation-free `no_std` one-shot, streaming, checked-u128-length, consuming-finalization and trait APIs; official zero-bit and 1,600-bit examples, text and million-byte values, exact rate boundaries, bounded partitions and raw-Keccak negatives; all four fixed-output algorithms match Python hashlib over 328 messages; 29 source-policy mutations, CI-enforced Miri/AddressSanitizer coverage, and the two shared Kani bounds remain enforced; no SHAKE, raw public permutation, acceleration, secret-state erasure, independent review, FIPS validation, or publication claim |
| `crates/brynja-hash-core/src/lib.rs`, `crates/brynja-hash-sha3/src/{shake128,shake256,sponge,error,lib}.rs`, `crates/brynja-hash-sha3/tests/{shake128,shake256}.rs`, `scripts/sha3`, `assurance/sha3-differential` | v0.24.2 complete portable SHAKE128 and SHAKE256 | Distinct consuming absorb and incremental output types; exact 168-byte/136-byte rates and `0x1f` suffix; allocation-free `no_std` one-shot, streaming, zero-length, repeated-squeeze, caller-buffer, checked-u128 input/output and common-trait APIs; official zero-bit and 1,600-bit examples, million-byte streams, exact rate boundaries, 343-byte output partitions, fixed-output domain negatives and strength-identity separation; all six FIPS 202 functions match Python hashlib over 328 messages; hostile assurance input is bounded by 343-byte XOF, 8 MiB stdin, 1,968-case and 240-second child limits with fallible decode/render allocation; nine total SHA-2/FIPS-202 Kani bounds, CI-enforced Miri/AddressSanitizer, reviewed hashes and 51 source-policy mutations; no raw permutation, package-external family acceptance, acceleration, secret-state erasure, independent review, FIPS validation, or publication claim |
| `assurance/sha3-public-api`, `scripts/sha3/{sha3_public_api,check-sha3-public-api,test-sha3-public-api}.py` | v0.24.3 portable FIPS 202 byte-oriented public usability acceptance | Standalone allocation-free `no_std` leaf/facade consumer; 24 fixed-output, ten XOF and twenty incremental-squeeze expectations over official and independent real inputs, exact and multiple rates, zero output, arbitrary byte tails, checked failures and domain separation; exact sixteen-package empty-home assembly, safe extraction and offline version-only run; reviewed hashes and executable negative output/API/rate/failure/domain/path/feature/phase/private/package fixtures; no production cryptography, arbitrary-bit API, hardened secret-bearing owner, acceleration, backend admission, independent review, FIPS validation, final v0.24.11 complete-API acceptance or publication claim |
| `assurance/hash-final-acceptance`, `scripts/hash/{final_acceptance,check-final-acceptance,test-final-acceptance}.py` | v0.24.11 combined modern-hash final acceptance | One downstream `no_std` executable links the complete SHA-2, ordinary SHA-3/SHAKE, and hardened FIPS 202 consumers; all twelve identities, ordinary byte, canonical arbitrary-bit, hardened public/secret, fixed-output, streaming and XOF profiles pass together; all seven CPU candidates are inventoried with zero admission; reviewed hashes and ten adversarial claim/evidence mutations bind package checks, supported Rust/target matrices, requirements, surfaces, secret owners and status tables; Fully implemented remains distinct from independent review and FIPS 140-3 validation |
| `security/pentest/v0.24.12.md` | Exceptional v0.24.12 complete cSHAKE assessment | One Medium hardened-metadata remanence finding is remediated by moving the customization discriminator and encoded setup length into two new registered byte-backed owner regions, clearing both at finalization and Drop, and binding all thirteen regions into source, mutation, Rust 1.90.0/1.98.0 MIR, LLVM IR and assembly evidence; repository-owner retest of exact remediation candidate `16539b17eff0b33282a0eeeb6708be21dc127973` passed with `PASS`/`PASS` and zero open findings; no backend admission, independent cryptographic review, FIPS validation or crates.io publication follows |
| `crates/brynja-mac-kmac`, `assurance/kmac-{conformance-rejected,differential,public-api,timing}`, `scripts/kmac` | v0.24.13 complete KMAC/KMACXOF implementation and pentest remediation | Complete KMAC128/KMAC256 and KMACXOF128/KMACXOF256 over hardened cSHAKE; strength-enforcing default APIs and explicit-feature conformance policy; opaque constant-time verified tags; typed-secret-default XOF output; byte and arbitrary-bit domains; registered key-encoding, metadata and verification cleanup; in-place cSHAKE reader transition and exact vacated-source wiping with no `Option::take`; an irreversible `StateConsumed` lifecycle prevents downstream reuse after extraction or explicit wiping and is bound by internal/package-external regressions plus Rust 1.90.0/1.98.1 terminal-transition ordering evidence; all twelve official NIST samples, 256 independent arbitrary-bit cases, malformed-input rejection, default-build compile rejection, package-external bare-metal acceptance, timing, twenty-two cumulative Kani bounds, Miri and AddressSanitizer evidence; caller-owned protocol tag bounds remain explicit; independent cryptographic review, FIPS validation, complete SP 800-185 family acceptance and publication remain absent |
| `crates/brynja-hash-tuple`, `assurance/tuplehash-{differential,public-api}`, `scripts/tuplehash` | v0.24.14 complete TupleHash/TupleHashXOF implementation and pentest remediation | Complete TupleHash128/TupleHash256 and TupleHashXOF128/TupleHashXOF256 over hardened cSHAKE; ordered structural whole-item and affine exact-length streamed-item APIs; canonical byte and arbitrary-bit inputs and outputs; fixed and partitioned incremental XOF output; ordinary public versus hardened typed-secret ownership; the remediated owner clears exact embedded reader sources, direct pending-bit storage, byte-backed remaining length, and clearing encoded-length staging; a pre-return item-open latch survives forgotten writers; strength is type-closed and Kani reaches the production reservation path; all twelve official NIST samples, 256 independently composed differential cases, malformed-input rejection, package-external bare-metal acceptance, twenty-four cumulative Kani bounds, Miri, AddressSanitizer, and Rust 1.90.0/1.98.1 MIR/LLVM/assembly cleanup evidence; final independent security retest passed, while independent cryptographic review, FIPS validation, acceleration, complete SP 800-185 family acceptance and publication remain absent |
| `crates/brynja-hash-parallel`, `crates/brynja-hash-parallel-std`, `assurance/parallelhash-{differential,public-api,std-public-api}`, `scripts/parallelhash` | v0.24.15 complete ParallelHash/ParallelHashXOF implementation and remediation | Complete ParallelHash128/ParallelHash256 and ParallelHashXOF128/ParallelHashXOF256 over hardened cSHAKE; exact SP 800-185 `B`, leaf-width, leaf-count and output encodings; allocation-free sequential caller workspace; byte and canonical arbitrary-bit input/customization/output; ordinary and hardened ownership; indexed caller-scheduled jobs, results and fail-closed ordered collectors lifetime-bound to the exact issuing plan; isolated native-thread adapter with explicit worker/leaf budgets, a shared fail-closed single-operation permit, pre-allocation cancellation, worker-sized reusable clearing storage, fallible scoped launch, deterministic joining and panic containment; all twelve official NIST samples, 256 independently composed arbitrary-bit cases, package-external bare-metal and hosted acceptance, twenty-five cumulative Kani bounds, Miri, AddressSanitizer and Rust 1.90.0/1.98.1 owner-cleanup evidence; independent cryptographic review, FIPS validation, combined SP 800-185 acceptance and publication remain absent |
| `assurance/sp800185-public-api`, `scripts/sp800185` | v0.24.16 portable SP 800-185 public API acceptance | One reviewed-hash-frozen zero-registry-dependency `no_std` consumer covers all fourteen named cSHAKE, KMAC/KMACXOF, TupleHash/TupleHashXOF, and ParallelHash/ParallelHashXOF identities; fourteen exact official outputs; ordinary and all fourteen hardened profiles; irregular streaming, multi-squeeze, arbitrary-bit, zero-length, exact-item, `B`, caller-scheduled leaf, production/conformance, real-data, leaf/crypto/main facade, Rust 1.90.0–1.98.1 and declared bare-metal target paths; existing independent differential campaigns remain mandatory; portable acceptance passes while cross-backend/native-parallel final acceptance, independent review, FIPS validation and publication remain absent |
| `security/pentest/v0.24.15.md` | Exceptional v0.24.15 ParallelHash/ParallelHashXOF assessment | Per-operation allocation/thread-launch and executor-wide concurrent resource-control gaps are remediated in exact candidates `adae60db066b6d2cd909d73d6c8331ffe5f88db7` and `b90bb083ffbfc82b2a07b858ff5b61ae47a276bd`; repository-owner final retest of the exact candidate passed with `PASS`/`PASS` and zero open findings; no backend admission, independent cryptographic review, FIPS validation, complete SP 800-185 family claim, or crates.io publication follows |
| `security/pentest/v0.24.14.md` | Exceptional v0.24.14 TupleHash/TupleHashXOF assessment and dependency-refresh disposition | Initial and follow-up source-remanence, state-movement, item-lifecycle, metadata-cleanup, proof-reachability, type-closure, and compiler-evidence findings are remediated in exact candidates `d29e2eb272483bcf24a5df65397a47592ae154b6`, `b7290b589c3347eb7da57bcf29e8d4a21624b315`, and `30f6231908170ce101a1cf79463f080ab61637b4`; repository-owner final review of that complete range and the focused exact `sanitization 2.0.4` adapter-pin delta retest through `d44f2deebc7d996b86d475b37b437a3d865b0716` found no Critical, High, or Medium issue; the report records `PASS`/`PASS` with zero open findings; no backend admission, independent cryptographic review, FIPS validation, complete SP 800-185 family claim, or crates.io publication follows |
| `security/pentest/v0.24.13.md` | Exceptional v0.24.13 KMAC/KMACXOF assessment | One High source-remanence issue, one Medium default-conformance misuse risk, two Low hardening observations, and one follow-up Medium terminal-state/domain-separation issue are remediated in exact candidates `96e7e40459bdecd983fd3bae021048f061af327a` and `c5a0ea904975f44ae9cb1a27f89b50f1f96e5923`; repository-owner retest of the final candidate passed with `PASS`/`PASS` and zero open findings; no backend admission, independent cryptographic review, FIPS validation, complete SP 800-185 family claim, or crates.io publication follows |
| `security/pentest/v0.24.2.md` | Exceptional v0.24.2 SHAKE128/SHAKE256 assessment | The assessment and first retest supplied two Medium repository-assurance denial-of-service findings; remediation binds per-request and aggregate resource limits, fallible allocations, timeout enforcement, five hostile subprocess cases and eight cumulative policy mutations; production SHAKE code is unchanged and independent second retest of exact candidate `c7af70e19def950f3a9004c18e5c869ef844c644` passed with zero open findings |
| `security/pentest/v0.24.3.md` | Voluntary v0.24.3 portable public-acceptance assessment | One Low missing standalone-fixture Clippy enforcement control was remediated with local and hosted warnings-denied execution, a corrected warning and policy mutations; independent retest of exact candidate `c7bd354e5bcf9a816c366cf24d0d88347771afc5` passed with `PASS`/`PASS` and zero open findings; no production cryptography, independent-review, FIPS-validation, backend-admission or publication claim |
| `crates/brynja-crypto-cpu/src/{keccak,keccak_constants,x86_avx2_keccak,aarch64_sha3_keccak}.rs`, `assurance/sha3-cpu-candidate`, `scripts/sha3/check-sha3-cpu-{codegen,qemu}.sh`, `security/cpu-{acceleration-boundary,backend-admissions}.toml` | v0.24.4 byte-oriented Keccak acceleration candidates | Zero-dependency `no_std` x86_64 AVX2 and AArch64 SHA3 candidates; thread-bound exact-feature sessions, direct zero-state KAT, health generation and permanent quarantine; 1,024-state direct permutation differential; 80 fixed-output and 28 XOF comparisons covering all six frozen identities and rate/multi-permutation boundaries; Rust 1.90.0/1.98.0 emitted AVX2 plus `eor3`/`rax1`/`bcax`; supplemental AArch64 QEMU execution; explicit RISC-V scalar-only disposition because pinned ratified authorities contain no qualifying Keccak route; zero public admission pending native provenance, migration, performance, side-channel, independent-review, erasure and FIPS evidence |
| `security/pentest/v0.24.4.md` | Exceptional v0.24.4 Keccak-candidate assessment | Repository-owner-confirmed green assessment of exact implementation candidate `2f755e821e31da9a5524320986c3eb9400f3cfad`; `PASS`/`PASS`, zero open findings and no remediation requested; does not admit a backend, establish general hardware support, replace independent cryptographic review, establish FIPS validation or change the zero-crate publication selection |
| `security/pentest/v0.24.5.md` | Voluntary v0.24.5 lifecycle-monitor assessment | Three initial Medium findings and one residual Medium append-only-history bypass are remediated; the final independent retest of exact signed candidate `116afe2390b61561c0d4414aa2a2dafbc3658a80` passed with `PASS`/`PASS` and zero open findings; complete local release verification passed, leaving green hosted GitHub and CodeQL before tag authorization |
| `standards/authority-{lifecycle-policy.toml,lifecycle.json,reviews.json,freshness.json}`, `standards/snapshots/authority-landings.json`, `scripts/standards/{lifecycle_model,lifecycle_network,lifecycle_reviews,check-authority-lifecycle,observe-authority-lifecycle,test-authority-lifecycle,capture-authority-landings}.py`, `.github/workflows/standards-lifecycle.yml` | v0.24.5 cross-authority lifecycle monitor and remediation | Deterministic 130-authority register; exact RFC/NIST/ITU-T/RISC-V/IANA identity, state, content, impact, requirement, symbol, evidence, and milestone binding; authoritative nonempty-or-explicit-empty errata parsing; schema-2 content-identified observation archive; exact review-to-authority/object/roadmap/evidence/passing-pentest binding; complete-history append-only enforcement over every reachable schema-2 archive with unavailable-blob rejection; exclusive private release artifacts; stable landing projections; retained unresolved drift; reviewed RFC 9846 errata 9157 and 9161; weekly/manual read-only evidence; release-age and live pre-tag gates; final complete 2026-09-03 PASS observation with zero new or unresolved drift; final independent retest passed with zero open findings; no production or cryptographic behavior change |
| `security/cryptographic-api-profile-{policy.toml,register.json}`, `docs/cryptographic-api-profile-register.md`, `scripts/cryptography/{api_profile_contracts,api_profile_model,rust_source_contract,mir_cleanup_flow,secret_owner_compiler,check-api-profiles,test-api-profiles,test-mir-cleanup-flow,check-secret-owner-compiler,test-secret-owner-compiler}.py`, adjacent owner contract modules, `assurance/api-profile-contract` | v0.24.6 cryptographic API-profile and secret-state closure, updated through v0.24.15 | Deterministic complete 22-dimension profiles for all 132 semantic capabilities; eight exact current, five registered capability and 73 design-only planned secret owners; eleven compiler-checked owner contracts and fourteen exact optimized-MIR cleanup targets on Rust 1.90.0/1.98.1; registrations match an independent canonical record while separate exact-coverage maps bind unique owner tests and complete crate/module caller/sanitizer identities; strict registered-owner MIR data-flow requires a fully anchored, non-unwinding sanitizer and one receiver definitely derived from `_1` on every path, while possible provenance follows sanitizer-result projections and rejects return escape, projected writes, alias escape, unmodeled effects and post-cleanup mutation and cleanup dominance covers every reachable normal and unwind exit; exact per-operation output, failure and authentication contracts; mandatory core clearing remains without optional adapters; 25 structural, 22 secret-output, lexical raw/cfg/macro/same-name, nineteen identity/target/data-flow/dominance, twenty-nine place/alias/lifecycle/CFG, and twenty-two registered identity/namespace/coverage mutations; standalone zero-dependency `no_std` lifecycle contract; no independent-review or FIPS claim |
| `security/pentest/v0.24.6.md` | Voluntary v0.24.6 API-profile closure assessment | The assessment and nine retests supplied thirteen Medium assurance-control findings covering inferred/fabricated owners, family-wide output downgrade, lexical parser confusion, same-named cleanup calls, circular future-registration evidence, empty MIR targets with weak identity binding, sanitizer-owner prefix confusion, incomplete namespace identity, incomplete MIR receiver/dominance analysis, unanchored callable identity, stale MIR provenance, unmodeled projected places, and sanitizer-result return or aggregate escape; all are remediated, the independent tenth retest reported zero open findings, and the report records `PASS`/`PASS` |
| `crates/brynja-hash-core/src/bit_string.rs`, `crates/brynja-hash-sha2/src/{bit_api,bit_input,sha224,sha256,sha384,sha512,sha512_224,sha512_256,sha512_state}.rs`, `crates/brynja-hash-sha2/tests/{bit_inputs,vectors/nist-bit-selected.txt,sha2_accelerated.rs}`, `assurance/sha2-bit-differential`, `assurance/sha2-public-api`, `scripts/sha2` | v0.24.7 complete SHA-2 arbitrary-bit inputs | Canonical borrowed MSB-first bit strings with explicit final width and zero unused bits; all-six portable and forced-backend one-shot APIs plus consuming incremental final-tail methods; checked 64-bit/128-bit FIPS length domains; 240 exact selected NIST CAVP records covering every tail residue, empty, padding, exact-block and multiblock cases; 1,008 bounded independent Python differential results; byte-API equivalence, candidate-backend parity, eleven total SHA-2/SHA-3 Kani bounds, Miri, AddressSanitizer and an 18-result package-visible `no_std` consumer; every backend remains unadmitted and ordinary state remains unkeyed and non-erasing; no independent review, FIPS validation, hardened-state completion, final family acceptance or publication claim |
| `crates/brynja-hash-sha2/src/hardened`, `crates/brynja-hash-sha2/tests/hardened.rs`, `assurance/sha2-hardened-api`, `assurance/sha2-public-api`, `scripts/sha2/{sha2_hardened,check-sha2-hardened,test-sha2-hardened}.py`, `scripts/sha2/check-sha2-hardened-codegen.sh` | v0.24.8 complete hardened SHA-2 states | Six distinct sealed portable byte/bit states over the frozen FIPS 180-4 compression math; eight registered byte-backed secret regions; explicit public declassification versus typed caller-owned secret output; unchanged public and cleared secret failure destinations; terminal/error/Drop/recoverable-unwind clearing; downstream and assembled-package `no_std` acceptance; compile-fail forgery/clone/format/reset/conversion rejection; thirteen cumulative Kani bounds, Miri, AddressSanitizer and exact Rust 1.90.0/1.98.0 MIR/LLVM/assembly cleanup evidence; excludes hardened acceleration, compiler-created copies, registers, caches, dumps, forgotten owners, termination, independent review, FIPS validation, final family acceptance and publication |
| `security/pentest/v0.24.7.md` | Exceptional v0.24.7 arbitrary-bit SHA-2 assessment | Two supplied assessments of exact implementation candidate `68d0e88450c25355f3a3aa0a8b1947d484fe6b90` each reported no Critical, High, or Medium finding; the permanent report records `PASS`/`PASS`, zero open findings and no remediation; ordinary-state erasure, backend admission, named independent cryptographic review, FIPS validation, final SHA-2 family acceptance and crates.io publication remain explicitly excluded |
| `security/pentest/v0.24.8.md` | Exceptional v0.24.8 hardened SHA-2 assessment | Two supplied assessments of exact implementation candidate `9bb19a27d5ce957a2cf4474e88e445dce7950da3` each reported no Critical, High, or Medium finding; the permanent report records `PASS`/`PASS`, zero open findings and no remediation; compiler-created-copy and platform-memory limits, accelerated hardened execution, named independent cryptographic review, FIPS validation, final SHA-2 family acceptance and crates.io publication remain explicit |
| `crates/brynja-hash-sha3/src/{bit_api,bit_string,sponge}.rs`, `crates/brynja-hash-sha3/tests/{bit_inputs.rs,vectors/nist-bit-selected.txt}`, `assurance/sha3-bit-differential`, `assurance/sha3-public-api/src/bit_api.rs`, `scripts/sha3/{check-sha3-bit-differential,import-nist-bit-vectors}.py` | v0.24.9 complete ordinary FIPS 202 arbitrary-bit domain | Distinct least-significant-bit-first canonical messages for all four SHA-3 and both SHAKE identities; arbitrary-bit SHAKE output with consuming final-tail squeezing; 76 reproducibly selected official NIST CAVP records, six official five-bit examples, 440 independent oracle cases, malformed-adapter rejection, package-external `no_std` acceptance, Kani, Miri and AddressSanitizer; excludes hardened state, independent review, FIPS validation, final family acceptance and publication |
| `security/pentest/v0.24.9.md` | Exceptional v0.24.9 FIPS 202 arbitrary-bit assessment | Supplied assessment of exact implementation candidate `3f6669f670472cea4f2a162e545db456ee368530` reported no Critical, High, or Medium finding; the permanent report records `PASS`/`PASS`, zero open findings and no remediation; ordinary-state erasure, hardened state, backend admission, named independent cryptographic review, FIPS validation, final family acceptance and crates.io publication remain explicitly excluded |
| `crates/brynja-hash-sha3/src/hardened`, `crates/brynja-hash-sha3/tests/hardened.rs`, `assurance/sha3-hardened-api`, `security/cryptographic-api-profile-{policy.toml,register.json}`, `scripts/sha3/{sha3_hardened,check-sha3-hardened,test-sha3-hardened}.py`, `scripts/sha3/check-sha3-hardened-codegen.sh` | v0.24.10 complete hardened SHA-3 and SHAKE states | Four sealed fixed-output states and two sealed absorb/reader typestate pairs cover byte and arbitrary-bit input plus byte and arbitrary-bit SHAKE output; explicit public declassification and affine typed-secret output; eleven registered byte-backed owner regions; complete secret-destination clearing on failure and Drop; ordinary/hardened equality across all identities, rate boundaries and multi-squeeze output; cancellation, early Drop and recoverable unwind; standalone bare-metal `no_std` consumer; eighteen cumulative Kani bounds, Miri, AddressSanitizer, Rust 1.90/1.98 exact MIR owner cleanup and release MIR/LLVM/assembly clearing evidence; accelerated hardened execution, compiler-created/register/cache/dump cleanup, independent review, FIPS validation, final v0.24.11 combined acceptance and publication remain absent |
| `security/pentest/v0.24.10.md` | Exceptional v0.24.10 hardened FIPS 202 assessment | One High secret-derived byte-array remanence finding is remediated with scalar lane/counter conversion, registered partial-output staging, every-width clearing tests, source mutations, and development/release MIR and LLVM gates; repository-owner retest of exact candidate `b3232116a66f908524d859aa40d1b1ab8e31f913` passed with `PASS`/`PASS` and zero open findings; the assurance-only follow-up moves full Miri/sanitizer execution from bounded GitHub CI to the mandatory local pre-tag gate without changing production Rust, manifests, APIs, dependencies, or results; accelerated hardened execution, independent cryptographic review, FIPS validation, final family acceptance and publication remain absent |
| `security/pentest/v0.24.1.md` | Voluntary v0.24.1 SHA3-384/SHA3-512 assessment | Subsequent review found one Medium incorrect-assurance-claim gap: CI scripts did not enforce the claimed SHA-3 Miri/AddressSanitizer coverage. Remediation adds both paths and four fail-closed policy fixtures; independent retest of exact remediation candidate `31ce5c95fdf4ea5eb6f1bb942de9f06c3f11f6d2` passed, and the report records `PASS`/`PASS` with zero open findings |
| `.gitignore`, `scripts/repository/{check-tracked-build-artifacts,test-tracked-build-artifacts}.py`, `scripts/sha3/check-sha3-differential.py` | Permanent generated-artifact trust boundary | Ignores Cargo output at every workspace depth, rejects any tracked path containing a `target/` component with root and nested broken fixtures, and runs the SHA-3 differential executable from a fresh temporary target with locked resolution and incremental compilation disabled |
| `security/pentest/v0.24.0.md` | Exceptional v0.24.0 portable SHA3-224/SHA3-256 assessment | One High tracked-build-artifact execution finding is remediated by deleting all 241 generated files, repository-wide ignore and rejection policy, and isolated differential builds; independent retest of exact candidate `208cde2b24e9aef314e2a59e530a5fd0f659151d` passed with `PASS`/`PASS` and zero open findings |
| `docs/unsafe-policy.md`, `scripts/repository/{unsafe_policy,check-unsafe-policy,test-unsafe-policy}.py`, workspace target policy | Exact unsafe exception inventory | Twelve source-hash-bound modules cover the core volatile clearer; SHA-256 and Keccak attestations; x86_64 SHA and AVX2 Keccak; combined AArch64 SHA2/SHA-512 and SHA3 Keccak; RV64 Zknh inline assembly; the opt-in std detector; and three unadmitted legacy SHA-1 session/x86/AArch64 modules with a passed exceptional retest, with exact allowance/block/item/safety-proof/instruction invariants; all other low-level/code-inclusion sites, external assembly and FFI are rejected, with eleven broken fixtures |
| `docs/first-party-rust-cryptography.md`, `scripts/{first_party_rust_crypto,check-first-party-rust-crypto,test-first-party-rust-crypto}.py` | Permanent first-party Rust cryptography golden rule | Rejects foreign/native source and binary artifacts, build scripts, build dependencies, Cargo native-link metadata, foreign ABIs, native link attributes, included native binaries, delegated software cryptographic providers, and any C/native FIPS wrapper, with nine broken fixtures |
| `assurance/zeroization-matrix.toml`, `scripts/check-zeroization-{evidence.py,codegen.sh,miri.sh,sanitizer.sh}` | v0.11.0 optimization and memory-safety evidence | MIR volatile-call, LLVM volatile-zero-store, target assembly byte-store, eleven stable compilers, nine targets, pinned Miri, pinned AddressSanitizer, and exact exclusion enforcement |
| `security/dependency-admissions/sanitization-2.1.1.toml`, `security/pentest/v0.11.1.md`, `docs/sanitization-admission-review.md`, `assurance/sanitization-admission`, `scripts/sanitization/{sanitization_admission,check-sanitization-admission,test-sanitization-admission}.py`, `scripts/sanitization/check-sanitization-candidate.sh` | Current exact first-party sanitization admission, refreshed at v0.24.52 | Package/source identity and hashes, exact no-feature one-package graph, exact current-versus-2.1.0 selected-TCB hashes, unsafe and residual-risk inventory, Rust/target evidence, adapter/core/FIPS isolation, closed payload-free source errors, six behavior tests, three compile-fail tests, seventeen broken fixtures, upstream PASS pentest evidence, and release-gate crates.io freshness/archive plus compiler/target-matrix verification |
| `crates/brynja-sanitization`, `scripts/sanitization/check-sanitization-adapter-codegen.sh`, workspace metadata and release-policy fixtures | v0.11.2 optional downstream sanitization adapter | Opaque fixed-size ownership, payload-free errors, transactional replacement, redacted diagnostics, explicit clear, exact Brynja-region copies, modern/legacy shared use, no facade/engine/FIPS activation, exact external identity and zero-feature/no-transitive graph, behavior/differential/unwind/capacity/compile-fail tests, Miri, and emitted MIR/LLVM/assembly evidence |
| `security/pentest/v0.11.2.md` | v0.11.2 exceptional repository-owner assessment | PASS/PASS, zero open findings, assessed implementation commit, scope, verification, publication state, and residual-risk record |
| `crates/brynja-test-support/src/keylog.rs`, `crates/brynja-test-support/tests/keylog.rs`, `scripts/repository/test-workspace-metadata.py` | v0.10.0 RFC 9850 repository-only key-log support | Exact ten-label and three-ending encoding, whole-line transactional preflight, every short output, closed diagnostics, permanent non-publication, and production dependency/feature/resolved-graph rejection fixtures |
| `crates/brynja-core/src/{entropy,secure_random}.rs`, `crates/brynja-core/tests/entropy.rs`, `crates/brynja-test-support/src/deterministic_random.rs`, `crates/brynja-test-support/tests/deterministic_random.rs`, `scripts/{entropy_contract_policy,check-entropy-contract,test-entropy-contract}.py` | v0.14.0 entropy and initialized secure-random contract | Exact purpose/strength/length inputs, non-cloneable state, bounded fork/reseed generation, transactional complete output, retry/permanent fault separation, terminal destruction/quarantine including explicit and Drop failures, deterministic repository-only fault injection, reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-OS-source enforcement, and nine broken fixtures; no algorithm, source-quality, FIPS, or independent-verification claim |
| `security/pentest/v0.14.0.md` | Voluntary v0.14.0 entropy-contract assessment | PASS/PASS with zero open findings after one Medium explicit-teardown terminal-handler omission was remediated through a common destruction-failure hook, exact-once regression coverage, and a ninth source-policy fixture |
| `crates/brynja-core/src/clock.rs`, `crates/brynja-core/src/clock/{duration,wall,monotonic}.rs`, `crates/brynja-core/tests/clock.rs`, `crates/brynja-test-support/src/deterministic_clock.rs`, `crates/brynja-test-support/tests/deterministic_clock.rs`, `scripts/{clock_contract_policy,check-clock-contract,test-clock-contract}.py` | v0.15.0 typed wall and monotonic clock contract | Canonical checked duration and signed Unix arithmetic, inclusive validity ranges, opaque generation-bound redacted monotonic instants, explicit unavailable reads, terminal rollback detection, purpose-bound deadlines, deterministic repository-only sources, reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-OS-clock enforcement, and nine broken fixtures |
| `security/pentest/v0.15.0.md` | Scheduled cumulative v0.15.0 checkpoint assessment | PASS/PASS with zero open findings for every change after signed public v0.10.0 through exact signed v0.15.0 implementation candidate `1aa4ad938438f0f2dc996b74b6364f1026c05e0f` |
| `crates/brynja-core/src/pending.rs`, `crates/brynja-core/src/pending/{request,effect,outcome,lifecycle}.rs`, `crates/brynja-core/src/provider_request.rs`, `crates/brynja-core/tests/{pending,pending_security}.rs`, `crates/brynja-core/tests/support/mod.rs`, `scripts/{pending_contract_policy,check-pending-contract,test-pending-contract}.py` | v0.16.0 pending operation and accelerator lifecycle | Exact certificate/signature/accelerator admission, exact authorizing-provider binding including a post-preparation pre-activation recheck, provider-derived nonzero precharge and non-forgeable permits, effect-free inert state preparation before guarded activation, poll/cancel and destruction-duty checks, affine no-state retry, unwind-safe borrowed opaque state across begin/resume/cancel, checked effect/backpressure bounds, authoritative external-key/accelerator/cache/DMA cleanup across completion/cancel/failure/exhaustion/Drop, closed outcomes, sixteen deterministic/adversarial tests, four compile-fail examples, reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI enforcement, and twenty-one broken fixtures; no provider effect, algorithm, platform, FIPS, or independent-verification claim |
| `crates/brynja-core/src/{fips,fips_build,fips_service,fips_session}.rs`, `crates/brynja-core/tests/fips.rs`, `scripts/{fips_architecture_policy,check-fips-architecture,test-fips-architecture}.py` | v0.17.0 FIPS-aware provider architecture | Broad operation-category sets with every current capability explicitly non-approved and every nonempty approved set rejected until exact algorithm identities exist; complete disjoint installed-provider classification; exact module-owned scalar/accelerated environment and feature assumptions; ordinary sealed-provider, backend-policy, opportunistic dispatch and std-adapter exclusion; nonzero deterministic-build digests; explicit SSP flow with destruction duties derived from the provider; trusted application-implementable exact-plan self-test entry that grants no execution or approved status, with opaque module-owned attestation gated at v0.173.0/v0.175.1 before either can become reachable; caller-session-scoped permanent failure on rejection, reentry, interruption, unwind or catastrophic event, with module-wide sibling-proof latching explicitly gated before executable/approved services at v0.175.0; generation-bound non-cloneable informational service indicators with no execution authority or broad provider-handle escape; six behavior groups, four compile-fail examples, reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-runtime-detection/no-global enforcement, and twenty-four broken fixtures; no module, algorithm, provider effect, self-test algorithm, CPU kernel, build reproduction, SSP effect, CMVP, certificate, validation or independent-verification claim |
| `security/pentest/v0.17.0.md` | Exceptional v0.17.0 FIPS-aware architecture assessment | Two High operation-only approval and SSP-destruction-source findings are remediated; repository-owner retest of exact signed candidate `bc83f44a9c8fdb710d03429b1669ee6c4449b054` passed with PASS/PASS and zero open findings; final full-delta review through exact signed candidate `3f889a2c07ae513235fd8cb9056faa983f2135e9` substantiated no open Critical, High, or Medium vulnerability and retained non-exploitable module-wide failure-latch and module-owned self-test-attestation prerequisites for v0.173.0/v0.175.1/v0.175.0 |
| `crates/brynja-core/src/security_outcome.rs`, `crates/brynja-core/src/security_outcome/{domain,resolution,state,outcome,external_key}.rs`, `crates/brynja-core/tests/security_outcome{,_commit}.rs`, `scripts/{security_outcome_policy,check-security-outcome,test-security-outcome}.py` | v0.18.0 mandatory security-outcome authority contract | Seventeen sealed decision domains; caller-owned one-pending authority with checked generations and permanent terminal latching; exhaustive accepted, approved, non-approved, rejected, pending, canceled, failed and terminal results; positive authority unavailable through public resolutions pending sealed exact-subject evidence; mandatory `AwaitingCommit` state retaining the exact disposition; opaque non-interchangeable disposition-specific outcomes with private rejection/failure reasons and exact commit validation; fail-closed pending/outcome `Drop`; mandatory self-test failure mapped to terminal integrity failure; exact rejection/failure-reason and terminal-transition separation; authority- and generation-bound single-consumption external-store destruction token; duplicate, cross-authority, provider-failure and abandonment rejection; fourteen behavior tests, seven compile-fail examples, six reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-effect/no-event enforcement, and twenty-nine broken fixtures; no policy, authentication, protocol, provider, storage, event, cryptography, independent-verification, or validation claim |
| `security/pentest/v0.18.0.md` | Exceptional v0.18.0 mandatory security-outcome assessment | PASS/PASS with zero open findings after three original High authorization/state issues, one original Medium abandonment issue, and one High disposition-laundering issue found by the first retest were remediated; clean second repository-owner retest covers exact signed candidate `635b229296be45b195d37d8111fd8ad8f8b1e571` |
| `crates/brynja-core/src/security_event.rs`, `crates/brynja-core/src/security_event/{event,record,queue}.rs`, `crates/brynja-core/tests/security_event.rs`, `scripts/{security_event_policy,check-security-event,test-security-event}.py` | v0.18.1 bounded observational security-event schema | Opaque derivation from exact pending/outcome values or non-ready snapshots; closed decision/disposition/terminal fields without authority generations, secrets, handles, identities, arbitrary strings, bytes, or stable correlation identifiers; explicitly untimestamped records with one-way caller wall/monotonic enrichment; deterministic fixed-capacity FIFO with immediate loss and visible saturating counters; ten integration tests, two internal boundary tests, three compile-fail examples, four reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-alert/no-effect enforcement, and twenty-two broken fixtures; no sink, delivery, persistence, serialization, authorization, protocol, cryptographic, independent-review, or FIPS claim |
| `security/pentest/v0.18.1.md` | Exceptional v0.18.1 bounded security-event assessment | PASS/PASS with zero open findings for exact signed implementation candidate `9ff9a459d8caae7e7f5c18b6576647487ba5b251`; no remediation required, no publication selected, and the complete delta remains in the scheduled v0.20.0 cumulative assessment |
| `crates/brynja-protocol/src/lib.rs`, `crates/brynja-protocol/src/tls/{content_type,error,record,dtls,dtls12_ciphertext}.rs`, `crates/brynja-protocol/tests/{wire_policy,tls_records,dtls_records}.rs`, `scripts/{record_framing_policy,check-record-framing,test-record-framing}.py` | v0.19.0 shared TLS and DTLS record framing | Externally selected private-field wire policies; borrowed TLS 1.2/1.3 and DTLS 1.2/1.3 plaintext/ciphertext envelopes; exact profile constants and bounds; permitted byte preservation; universal modern Heartbeat rejection; categorical TLS 1.3 cleartext application-data rejection remediating the initial High finding; caller-buffer transactional encoding; eighteen behavior tests, three compile-fail examples, seven reviewed hashes, 500-line/no-std/no-alloc/no-unsafe/no-I/O/no-crypto enforcement, and thirty broken fixtures; no version negotiation, downgrade, decryption, authentication, sequence reconstruction, replay, handshake, engine, interoperability, independent-review, or FIPS claim |
| `security/pentest/v0.19.0.md` | Exceptional v0.19.0 shared record-framing assessment | One High TLS 1.3 cleartext application-data finding is remediated by version-specific plaintext admission and a dedicated closed error; repository-owner retest of exact signed remediation candidate `238d4bac75eecce9dde63700c53f13e6f7a9aaed` passed with `PASS`/`PASS` and zero open findings; no publication selected, and the complete delta remains in the scheduled v0.20.0 cumulative assessment |
| `crates/brynja-encoding-der/src/der.rs`, `crates/brynja-encoding-der/src/der/{error,limits,reader,tag}.rs`, `crates/brynja-pki/tests/der_reader.rs`, `scripts/{der_reader_policy,check-der-reader,test-der-reader}.py` | v0.20.0 bounded DER framing | Borrowed non-recursive primitive/start/end traversal; canonical low/high identifier and definite minimal length enforcement; pre-access semantic parent-boundary isolation; exact header/content/encoded slices; immutable input, depth, node, per-parent child, identifier-octet, length-octet, value-size, work and const-stack ceilings; transactional failure; fourteen integration tests, three compile-fail examples, an exhaustive 65,536-input two-octet corpus, six reviewed source hashes, 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-I/O/no-provider/no-crypto enforcement, and thirty-three broken fixtures; the scheduled assessment's Low oracle is remediated and repository-owner retest passed with zero open findings; no ASN.1 primitive semantics, SET ordering, X.509, cryptography, independent verification, or FIPS claim |
| `crates/brynja-encoding-der/src/asn1.rs`, `crates/brynja-encoding-der/src/asn1/{error,integer,bit_string,object_identifier,string,time,constructed,value}.rs`, `crates/brynja-pki/tests/asn1.rs`, `scripts/{asn1_value_policy,check-asn1-values,test-asn1-values}.py` | v0.21.0 canonical ASN.1 values | Borrowed exact DER BOOLEAN, INTEGER, BIT/OCTET STRING, OBJECT IDENTIFIER, admitted character string, UTC/GeneralizedTime, SEQUENCE, SET, and SET OF validation; checked conversions/arcs/calendar rules; direct SET tag and padded-octet SET OF ordering; nine behavior groups with exhaustive Boolean, bit-padding, and OID corpora; six compile-fail examples; ten reviewed hashes; 500-line/no-std/no-alloc/no-unsafe/no-FFI/no-I/O/no-provider/no-crypto enforcement; and forty broken fixtures; no schema decoder, DEFAULT omission, ISO 2022 escape strings, AlgorithmIdentifier, X.509, independent verification, or FIPS claim |
| `security/pentest/v0.21.0.md` | Exceptional assessment of exact signed v0.21.0 implementation candidate | `PASS`/`PASS`, zero open findings, no source remediation; retains schema-specific validation, unimplemented X.509/cryptography, independent-review, and formal/differential evidence cautions; the delta remains in the scheduled v0.20.0-to-v0.25.2 assessment |
| `security/pentest/v0.20.0.md` | Scheduled cumulative v0.20.0 checkpoint assessment | No Critical, High, or Medium finding; one Low nested DER header semantic-boundary oracle was remediated through pre-access parent-boundary enforcement and focused regressions; repository-owner retest of exact signed remediation candidate `7fd31b4cc536cb2dce1a565fa3551365b086000f` passed with `PASS`/`PASS` and zero open findings |
| `requirements/policy.json` | Reviewed stable requirement identifiers, lifecycles, decisions, owners, targets, tests, evidence, and residual risk | Schema, source, lifecycle, transition, anchor, ownership, and claim validation |
| `requirements/domain-scope.toml`, `requirements/domains/*.toml` | Reviewed v0.3.3 authority, invariant, work-bound, test-polarity, surface-group, and deferral policy | Exact field, role, owner, lifecycle, domain, mapping, and completeness validation |
| `requirements/domain-sections.toml` | Reviewed per-requirement bindings for all 364 domain normative RFC sections | Exact source/requirement pairs, semantic revisions, extraction anchors, section hashes, and explicit disposition validation |
| `requirements/transport-scope.toml`, `requirements/transport-exceptions.toml` | Reviewed v0.3.4 transport authority, owner, rejection, caller boundary, registry-group, and deferral policy | Exact field, role, owner, lifecycle, domain, mapping, completeness, and broken-fixture validation |
| `requirements/transport-sections.toml` | Reviewed per-requirement bindings for all 550 transport normative RFC sections | Exact source/requirement pairs, semantic revisions, extraction anchors, section hashes, and explicit disposition validation |
| `requirements/residual-policy.toml` | Reviewed optional, HPKE, ECH, ML-KEM, entropy, operational, legacy, and residual surface groups with all 764 surface identities explicit | Exact per-surface source, owner, lifecycle, disposition, reciprocal requirement link, homogeneous code/test boundary, and prior-coverage complement validation |
| `requirements/residual-sections.toml` | Reviewed per-requirement bindings or explicit dispositions for all 182 residual normative RFC sections | Exact source/requirement pairs, semantic revisions, extraction anchors, section hashes, explicit exclusion validation, and global reconciliation with domain and transport policies |
| `requirements/authority-claims.toml` | Local distribution rights, mutable-authority refresh rules, source-free plan boundaries, the resolved hybrid-source gate, and blocked legacy and FIPS gates | Exact authority, roadmap, surface, owner, URL, status, rights, blocker, resolution, and completeness validation |
| `requirements/schema.json` | Deterministic lifecycle and transition contract | Byte-for-byte regeneration |
| `requirements/matrix.json` | 172 resolved requirements bound to exact source, section, errata, authority role, registry, surface, and immutable parent-history evidence | Byte-for-byte regeneration and 110 positive/broken-fixture tests |
| `requirements/indexes.json` | Bidirectional source, decision, owner, target, test, and evidence mappings | Generated from and cross-checked against the matrix |
| `requirements/coverage.md` | Human-readable pilot lifecycle, strength, scope, and index coverage | Generated and byte-compared with the machine evidence |
| `requirements/domain-coverage.json` | Exact coverage of 55 cryptography/encoding/PKIX authorities, 364 normative RFC sections, and 3,325 selected surfaces | Deterministic generation, byte comparison, 352 mapped sections, eleven cross-bundle delegations, one explicit exclusion, exact hashes, and domain fixtures |
| `requirements/transport-coverage.json` | Exact coverage of 40 transport authorities, 550 normative RFC sections, 64 owner milestones, and 485 selected surfaces | Deterministic generation, byte comparison, 539 mapped sections, eleven explicit dispositions, exact DTLS RRC and RFC 6066 ownership, and transport fixtures |
| `requirements/residual-coverage.json` | Exact coverage of 33 residual authorities, 182 normative RFC sections, and 792 formerly uncovered surfaces | Deterministic generation, byte comparison, explicit-surface complement proof, 165 exact section mappings, 17 reviewed exclusions, exact anchors and hashes, and 22 residual fixtures |
| `requirements/closure.json` | Bidirectional closure across 130 currently locked sources, 1201 ordered non-RC roadmap rows, 4,459 current surfaces, and 172 requirements, with OpenPGP and newly expanded family-completeness rows fenced by explicit authority admission | Complete source-to-plan, plan-to-source, source-to-requirement, reciprocal surface-to-requirement, requirement-to-owner, rights, refresh, blocker, and resolution validation |
| `package-policy.toml` | Complete package and dependency boundary | Workspace metadata validators and fixtures |
| `github-release-controls.toml` | Protected release branch requirements | Local fixtures and authenticated live release check |
| `sbom/brynja.spdx.json` | Complete Cargo dependency graph | Deterministic SBOM comparison |
| `security/pentest/vX.Y.Z.md` | Permanent scheduled or exceptional checkpoint outcome with previous-public-tag baseline and cumulative change scope | Stage-aware release-readiness, range, and report-history validators |
| `assurance/policy.toml` | Bounded first-party mutation and differential contracts, three OS-less targets, separate stable/Kani toolchains, and five exact external assurance-tool pins | Schema, bounds, target, workflow, manifest-isolation, pin, source-kind, owner, and broken-fixture validation |
| `assurance/evidence.json` | Deterministic binding of assurance policy, runners, process-containment preconditions, bounded-input controls, native-host CI, stable/Kani toolchain documentation, and every Cargo manifest | Byte-for-byte regeneration and 45 positive/broken assurance fixtures |
| `security/pentest/v0.11.0.md` | Exceptional review of the first unsafe owned-memory destruction boundary | Required PASS/PASS committed-report gate before the v0.11.0 development tag; no crates.io publication; scope remains included in v0.15.0 cumulative review |

The v0.3.0 ledger, v0.3.1 decisions, v0.3.2 matrix foundation, v0.3.3
cryptography/encoding/PKIX population, v0.3.4 TLS/DTLS/QUIC-TLS population,
and v0.3.5 optional, legacy, operational, and residual closure are planning
and governance evidence only. v0.5.0 implements the alert and failure value
domains, v0.6.0 adds the source-free bounded numeric/resource foundations, and
v0.7.0 adds only the source-free borrowed read cursor, v0.8.0 adds only the
source-free transactional write cursor, v0.9.0 adds only the exact
caller-owned workspace and monotonic arena model, and v0.10.0 adds only the
abstract secret-lifetime contract and isolated test key logger recorded above.
v0.11.0 adds only the exclusively borrowed owned-region primitive and its exact
local-allocation clearing evidence. The current admission exact-pins `sanitization 2.1.1`;
v0.11.2 implements the separately selected adapter without activating it from
any facade, engine, default feature, or FIPS module. v0.12.0 adds only the
fixed-width constant-time foundation and bounded emitted-code witnesses above;
it does not establish protocol-level constant-time behavior. v0.13.0 adds only
provider authority and bounded request metadata; it implements no provider
effect or cryptographic operation. v0.15.0 adds only typed clock values,
source capabilities, rollback detection, and deterministic repository-only
fixtures; it implements no OS clock, PKI validation, protocol timer, ticket
service, replay storage, cryptography, or FIPS service.
v0.16.0 adds only pending-operation ownership and terminal cleanup authority;
it implements no pending effect, external-key or accelerator operation, or
cryptographic service. v0.17.0 adds only inert FIPS-aware configuration,
self-test-state, permanent-failure and service-indicator contracts; it
implements no FIPS module, cryptographic service, validation process or claim.
v0.18.0 adds only mandatory typed security outcomes and external-key completion
authority; it implements no decision policy, provider or storage effect,
protocol engine, cryptographic service, validation process, or claim.
v0.18.1 adds only bounded observational duplicates of those mandatory values,
caller timestamp enrichment, deterministic caller-owned buffering, and visible
saturating loss accounting; events remain non-authoritative and add no audit
delivery, persistence, protocol, cryptographic, verification, or FIPS claim.
v0.19.0 adds only shared bounded TLS and DTLS record-envelope parsing and
transactional encoding after external typed version selection; it adds no
negotiation, fallback, record protection, replay, handshake, I/O, complete
engine, interoperability, independent-review, or FIPS claim.
No other ledger, surface, or planned protocol requirement entry is an implementation,
interoperability, independent-review, security, or FIPS validation claim.
