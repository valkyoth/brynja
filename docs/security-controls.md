# Security Controls

The [Fp25519 leaf](../crates/brynja-math-prime-field/README.md) keeps its
representation private and fixes the modulus in the type. A 32-byte import
rejects values at or above the modulus instead of reducing them; reduction
is a separate operation on 64 bytes. The [proof and test record](../release-notes/RELEASE_NOTES_0.33.0.md#what-the-arithmetic-proofs-cover)
distinguishes the full-width decoding, addition and subtraction proofs from
the bounded multiplication proof and full-width differential tests.

The [fixed-limb foundation](../crates/brynja-math-fixed/README.md) admits
only three storage widths. Arithmetic traverses the selected width, including
leading zeros; an invalid export length is rejected before the first write.
The [tests and proof](../release-notes/RELEASE_NOTES_0.32.0.md) distinguish
arithmetic correctness from timing and key validation.

The Montgomery context rejects noncanonical public operands before changing
output. It checks the originating context of every residue input and
destination; distinct instances are not interchangeable. Wide reduction
checks the high half against the modulus before using the single-subtraction
bound. See the [v0.32.1 checks](../release-notes/RELEASE_NOTES_0.32.1.md).

The opt-in [secret-exponent operation](../release-notes/RELEASE_NOTES_0.32.2.md#secret-exponent-development-path)
uses a public base and modulus, scans the full borrowed exponent, and
returns decoded bytes in a clearing guard. The bounded reducer does not
perform the public value checks on exponent-derived intermediates.
Functional tests of these controls are not timing qualification.

The portable ChaCha20-Poly1305 sender checks lengths before spending an
invocation and spends it before keyed work. Both layouts stage output; the
opener verifies the full received tag before decrypting. See the
[interruption tests and bounded transaction proof](assurance/chacha20poly1305-portable.md).

The standalone Poly1305 owner consumes its one-time key for one message and
verifies all 16 tag bytes before returning a decision. It clears the caller's
borrowed key storage on normal return or unwinding drop. See the
[field proofs and linked cleanup review](assurance/poly1305-portable.md).

The default constructors stay portable. An explicit SIMD handle must pass its
startup known-answer test before it accepts caller data; a failed self-test is
not permission to retry on another backend. The paired AEAD keeps the same
nonce consumption, authenticate-before-decrypt and staged output rules. RV64
has a standalone MAC only. [Platform checks and negative controls](../release-notes/RELEASE_NOTES_0.31.2.md)
cover the named builds, not every compiler, ISA or libc.

The [portable ChaCha20 owner](assurance/chacha20-development.md) rejects a
whole request before mutation if its counter range is too short. It cannot
prevent a second owner from reusing that range and provides no integrity tag.
The opt-in SSE2 and NEON owners use the same reservation before touching output.
They do not change which implementation the portable constructor uses.
The [installed-consumer check](../assurance/chacha20-consumer/README.md)
checks that a required SIMD import fails when unavailable and that an invalid
nonce width, wide counter or aliased input/output is rejected by the compiler.

The [v0.29.4 installed-consumer check](../assurance/aead-installed-consumer/README.md)
exercises send exhaustion and rejection without releasing unauthenticated
plaintext through both public import paths. The fixture reconstructs public
test vectors, not application-safe IV allocations.

## Paired native AES-GCM and GMAC (v0.29.3)

Only an explicitly requested, healthy AES-NI/PCLMUL or Arm AES/PMULL pair may process a message
via the accelerated owners. Both startup checks precede key import. A
pre-key `Unavailable` lets the application choose a portable owner on a
compatible build. A failed check or operational error is not permission to
retry with another backend; retirement covers all keys borrowing that pair.
An ordinary tag mismatch rejects the message without retiring a healthy pair.
The [interruption tests](assurance/aead-accelerated-development.md#focused-composition-and-lifecycle-checks)
exercise the same nonce-spending, scratch-clearing and output-commit rules
as the portable contract.

## Portable GMAC development contract (v0.29.1)

For `BRY-REQ-CRYPTO-0021`, a sender authenticates AAD using its next reserved IV; there is no per-message
IV override. A verification-only owner cannot generate tags. The owner fixes
the tag and IV widths and reuses the portable GCM verification path that
compares every admitted tag byte before deciding success. That source-level
property is not target timing qualification. Keys, reservations across restarts,
and replay limits remain the application's responsibility. See the
[downstream and corpus checks](assurance/gmac-development.md).

## Portable AES-GCM development contract (v0.29.0)

For `BRY-REQ-CRYPTO-0007`, deriving the GHASH subkey must succeed before
processing either the IV or authenticated data. The receiver authenticates
before decrypting. Seal and open stage their results in caller-supplied
scratch and only copy to the destination on success. A failed open preserves
the ciphertext in place or the previous bytes of a separate destination.
This is not a crash-atomic write or a guarantee about registers and spills.

The sender spends its IV once keyed work begins, including on error or unwind.
The application must coordinate and persist disjoint reservations across all
imports of a key, keep a single tag policy per key, and enforce its protocol's
own message, verification-attempt and lifetime limits. See the
[reservation rules and verification scope](assurance/aes-gcm-development.md).

## Portable GHASH development contract (v0.28.0)

For `BRY-REQ-CRYPTO-0006`, the portable implementation interprets the most
significant wire bit as the coefficient of 1. Multiplication uses 128 fixed
iterations per absorbed block and no secret-indexed tables. Only public byte
counts and chunk positions control traversal. The [host screen](assurance/ghash-portable-screen.md)
is evidence for two particular builds, not a constant-time guarantee for all
compilers or targets.

Both the direct crate and facade require explicit raw access via `hazmat-ghash`.
Cargo features are additive within a dependency graph, not access controls.
The caller supplies a 16-byte subkey, separate 16-byte workspace, and a byte
budget. Set that budget at the application boundary: a very large budget
still permits correspondingly large CPU work. An over-budget update consumes
nothing; finishing on a partial block consumes the owner, clears workspace,
and leaves output unchanged. Successful finish returns a clearing owner over
the raw intermediate. Never expose it as a public authentication tag.
The caller owns key erasure and any copies. Drop cannot clear forgotten
owners, compiler spills, or registers.

The [verification record](VERIFICATION_STATUS.md#portable-ghash-v0280-development)
distinguishes field arithmetic and lifecycle tests from target-specific
observations. This primitive neither derives keys nor chooses nonces, frames
GCM inputs, masks tags or makes an authentication decision. Ordinary
`Ghash::new` has no provider or hardware dispatch path to fail over to.
From v0.28.2 the separate `ghash-runtime-execution` feature and
`new_with_backend` constructor opt into Linux x86_64 PCLMUL, Linux RV64
scalar Zbc, or AArch64 little-endian Linux/macOS PMULL. Arm checks NEON, AES
and PMULL separately and runs a GHASH known-answer test; this is not a timing
qualification ([original alarm and follow-up](assurance/ghash-acceleration.md#arm-public-pmull-route)).
Neither AES instructions nor Zbkc alone admit the RV64 route.
Prefer mode may fall back only for missing support. A failed startup test
rejects the constructor without changing the workspace. This is per-owner
quarantine, not process-wide hardware retirement or continuous fault detection.

## RISC-V AES candidate controls (v0.27.4)

`BRY-REQ-CRYPTO-0005` remains **planned** at the family-qualification level.
The source-bound API register retains the existing AES development owners;
this candidate adds no qualified capability or new public owner. FIPS 197-upd1
governs AES semantics; the exact scalar-instruction contract and pinned ISA
references are recorded in the [development record](assurance/aes-riscv-development.md).
The following are Brynja controls, not claims of FIPS validation.

| Control | Enforcement and evidence boundary |
| --- | --- |
| Exact ISA admission | RV64 Zkne and Zknd are both required in evidence builds; ordinary static/hosted routes reject. Missing-feature and ordinary-route QEMU tests exercise rejection before mutation. No vector bundle is admitted. |
| AES identity and bounded work | Separate 128/192/256-bit expansion and forward/inverse leaves; fixed block size and public round counts. Packaged NIST KAT/MCT/MMT and independent OpenSSL replay check outputs; linked leaf analysis checks bounded memory/control, treating AES instructions as opaque. |
| Authority lifecycle | Startup, session entry and completion checks; stale generation, revocation and failed/incomplete operations quarantine. Existing authority misuse tests execute under QEMU; linked session/startup reviews bind those retained paths. |
| Caller buffers and clearing | Guarded alignment-residue tests, injected errors/unwinds, constructor rejection and cached/ephemeral owner tests. Linked constructor/public/secret/clear reviews bind staging, publication, rejection and cleanup, not arbitrary unwinder behavior or spill erasure. |
| API and dependency boundary | Paired compiler probes and no_std builds preserve ownership and exact feature contracts; archive-only direct/facade consumers avoid checkout-only success. |
| Claim restraint | The cloud host lacks the required extensions. QEMU execution and bounded byte reviews do not qualify native timing, DIT, power/EM or operational fault resistance. Ordinary admission stays closed. |

The [misuse coverage inventory](assurance/aes-riscv-development.md#misuse-and-bounded-work-disposition)
maps existing regressions and explicitly identifies non-applicable stream/mode
requirements. Verification is separately selected through `brynja-verify`;
neither this mapping nor the release version makes old fingerprints current.

## AES-192/256 development contract (v0.27.1)

The default-off `hazmat-aes-block` API extends the portable block implementation
with distinct `Aes192Key`/`Aes256Key` and optional `Aes192ExpandedKey`/
`Aes256ExpandedKey` owners. The existing façade forwards that feature explicitly.
All blocks are 16 bytes. Imports require exactly 24/32 key bytes; caller-backed
cached schedules occupy exactly 208/240 bytes and are key-equivalent material.
There is no public const-generic algorithm, automatic key-size selection, heap
allocation, key export, mode, authentication, implicit acceleration or hardware
requirement. The optional external-provider API still covers AES-128 only.

`BRY-REQ-CRYPTO-0005` remains **planned** at the family-qualification level.
The source-bound owner register separately records
`development.algorithm.aes192` and `development.algorithm.aes256`; passing
development checks does not promote `algorithm.aes` to a qualified capability.
The normative source remains the pinned FIPS 197-upd1 used below. These Rust
ownership and failure rules are additional Brynja controls, not FIPS mandates.
All check IDs in this table are scoped to `aes/` in `brynja-verify`.

| Requirement / source | Enforcement | Scoped evidence |
| --- | --- | --- |
| Exact identity and parameters (§3.4, §5 Table 3) | Named key types, exact array lengths, 12/14 rounds, no caller-defined variant | `wide-vectors`, `wide-api-msrv`, `wide-api-current`; compile-time production parameter assertion |
| Expansion (§5.2, Appendix A.2/A.3) | AES-192 word dependency; AES-256 additional SubWord; guarded 208/240-byte schedule and four-byte word | `rounds-and-faults` complete schedule answers and injected errors/unwinds; `wide-kat`, `mutation-controls` |
| Forward and inverse operations (§5.1/§5.3) | Distinct directions, final-round handling, table-free shared field arithmetic | `wide-kat` all 700/810 single-block records, `wide-differential` 4096 comparisons per width through both owner forms, `wide-optimized-kat` |
| Bounded arithmetic (Brynja control) | Exact parameter triples, fixed public loop bounds and checked schedule access | `field-layout-proof` five production-helper proofs; schedule-index proof assumes aligned admitted offsets, not full-cipher/loop correctness |
| Borrowing and output ownership (Brynja control) | Private clearing storage, no Copy/Clone/Debug/Send/Sync, disjoint borrows, output lifetime independent of key | `wide-vectors`, `wide-api-msrv`, `wide-api-current`, `downstream`, `downstream-matrix` |
| Failure and ciphertext release (Brynja control) | Secret destination admitted before expansion and cleared on error/unwind; public destination committed only after success with explicit acknowledgement; no public decrypt | `rounds-and-faults`, `asan-faults`, `wide-vectors`, `wide-asan-vectors` |
| Ephemeral/cached cleanup (Brynja control) | Ordinary operations expand locally; optional cached owners retain schedules until consuming clear/Drop; local guards delegate to core | `owner-dispatch`, `wide-operation-cleanup`, `wide-miri-ownership`; Miri covers two selected canary/lifecycle tests, not every fault path |
| Public consumer and no_std boundary | Direct/façade imports, exact features/dependency closure, 18 tests across all widths | `downstream-matrix`: 56 host configurations on fourteen compilers; four endpoint Cortex-M builds are compile-only, checkout sources rather than archives |
| Bounded emitted-code review | All eleven helpers checked for secret LLVM control/address flow; reviewed x86_64 instruction-stream fingerprints | `dataflow-review`: Rust 1.90.0/1.99.1 abort/unwind, not wrapper/core analysis, final-linked code or whole-program constant time |
| Bounded timing observation | 26 zero/FF contrasts over ephemeral/cached operations and cached import/Drop; independent preflight, fixed population/threshold, retained alarms | `wide-timing-screen`: Rust 1.99.1, one Linux x86_64 logical CPU; not fixed-versus-random, cache, physical or cross-target qualification |

The [development evidence contract](assurance/aes-wide-development.md) records
the measurements and remaining acceptance work. The scheduled v0.27.2 package,
MCT/MMT, broader emitted-code and stronger timing campaigns are not silently
counted as complete. Caller copies, compiler spills/registers, forgotten owners,
aborts, paging, dumps and physical side channels remain outside owned-storage
clearing. Cached schedules deliberately increase secret lifetime/footprint;
choose ephemeral owners when reuse is unnecessary. Neither raw encryption nor
successful decryption authenticates a message. Applications must supply secure
keys and a reviewed authenticated construction and bound the number of calls.
See the [wide-key threat boundary](threat-model.md#aes-192256-block-boundary-v0271-development).

## AES-128 development contract (v0.27.0)

The development-only [`brynja_crypto::aes`](../crates/brynja-crypto/src/aes.rs)
implements one AES-128 block operation at a time. The planned family requirement
`BRY-REQ-CRYPTO-0005` remains **planned**, not silently completed by this subset.
The [owner register](cryptographic-api-profile-register.md#development-only-variant-owners)
separately records `development.algorithm.aes128`, its real fields, guarded
temporaries, operation-specific destinations and limited lifecycle scope.

The normative algorithm mapping below uses
[FIPS 197-upd1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf).
The ownership and failure rules are Brynja's additional API controls, not claims
that FIPS specifies this Rust interface. Evidence IDs are under `aes/` in
`brynja-verify`; registration alone is not a passing execution or certification.

| Requirement / source | Enforcement | Scoped evidence |
| --- | --- | --- |
| State ordering and fixed block/key parameters (§3.4, §5 Table 3) | Column-major 16-byte state, exact 16-byte key and buffers, ten rounds | `vectors`, `api-msrv`, `api-current` |
| Field operations (§4), forward/inverse substitutions (§5.1.1, §5.3.2) | Fixed-work polynomial arithmetic, inversion and affine maps, no secret-indexed tables | `rounds-and-faults`, `field-layout-proof`, `mutation-controls`; proof covers multiplication, not full substitution |
| Forward rounds (§5.1) and inverse rounds (§5.3) | Separate operation direction, inverse order/coefficients, final-round handling | `vectors`, `differential`, `optimized-vectors`, `mutation-controls` |
| Key expansion (§5.2, Appendix A.1) | Ephemeral 176-byte schedule, four-byte word guard, AES-128 round constants | `rounds-and-faults` full schedule answer, `vectors`, `operation-cleanup` |
| Key import and output ownership (Brynja control) | Private clearing regions; no Copy/Clone/Debug/Send/Sync; exact disjoint storage; consuming clear | `ownership`, `api-msrv`, `api-current`, `owner-dispatch`, `operation-cleanup` |
| Secret-output failure (Brynja control) | Admitted destination clears on error/unwind; output owner survives independently of key | `rounds-and-faults`, `asan-faults`, `miri-ownership` |
| Explicit ciphertext release (Brynja control) | Consumed `PublicCiphertext` acknowledgement; output unchanged until final commit; no public plaintext path | `vectors`, `rounds-and-faults`, `api-msrv`, `api-current`, `miri-public` |
| Local temporary destruction (Brynja control) | Schedule, state, word and row-copy guards delegate clearing to core | `rounds-and-faults`, `asan-faults`, `owner-dispatch`, `operation-cleanup` |
| Bounded work and portable surface | One fixed-size block, no heap, callback, implicit backend or unbounded input; ephemeral schedule by default, optional caller-owned cached schedule cleared on clear/Drop | `msrv-vectors`, `no-std-thumb`; Cortex-M is compilation only |
| Downstream portable API (Brynja control) | Isolated direct/façade consumers, exact active dependencies/features, six AES-128 lifecycle/vector tests within eighteen all-width tests in debug/release | `downstream`, `downstream-matrix`; fourteen host compilers, endpoint-only Cortex-M compile, checkout sources rather than archives |
| Bounded timing diagnostic (observation, not a security guarantee) | Fixed-width zero/FF key/block contrasts, independent OpenSSL preflight, balanced order and fail-on-alarm without retries | `timing-screen`; six campaigns on Rust 1.99.1 Linux x86_64, raw samples retained, not constant-time qualification |
| Bounded emitted dataflow (not whole-program qualification) | All loaded bytes tainted; reject secret branches, addresses and control operands in six AES-128 helpers within the eleven-helper all-width check; explicit assembly control/address review with pinned instruction streams and a restricted scalar inverse checker | `dataflow-review`; Rust 1.90.0/1.99.1 x86_64 abort/unwind; changed streams require re-review; not an assembly noninterference proof; excludes wrapper/core machine code, final application LTO and other targets |

All four KAT files and 568 records are identified in the
[development evidence contract](assurance/aes128-development.md). The independent
oracle covers 4096 public block comparisons. Neither constitutes a full AESAVS
validation campaign. Source-review, API contracts, runtime tests, bounded proofs
and emitted clearing dispatch have distinct scopes; none substitutes for the
others or establishes machine-code constant time.

The broad symmetric-cipher profile also plans key generation, incremental modes,
cancellation, provider and backend integration. This raw block API does not
pretend to implement those dimensions. Callers supply securely generated key
material; `new` imports bytes and does not assess entropy. There is no rekey or
reset operation: drop/clear the old owner before reusing its storage. Fixed-size
operations have no cancellation callback, while applications must bound the
number of calls. Do not treat raw blocks as authenticated message encryption or
construct ECB messages by repeating this API. Modes, IV/nonce policy, padding,
authentication, replay protection, protocol admission and TLS remain separate.

Residual limits: caller input/copies, scalar compiler temporaries, registers,
spills, caches, abort, `mem::forget`, paging, dumps and physical remanence are
outside the owned-region cleanup claim. The emitted checks cover pre-link
x86_64 library artifacts on the two pinned compilers, not final application LTO
or deployed-target timing. Independent review and side-channel qualification
remain pending; see the [threat model](threat-model.md#aes-128-block-boundary-v0270-development).

## HKDF development contract (v0.26.0)

The table below records the original v0.26.0 scope. In v0.35.3, generic
Extract/Expand also accepts [four SHA-3 identities](assurance/hkdf-public-api.md#sha-3-coverage-and-limits).
The [compiled cleanup checks](assurance/hkdf-public-api.md#compiled-cleanup-v0353)
now cover both families. TLS label framing and existing timing measurements
in the modern crate remain SHA-2 only.

This section describes the implemented portable composition, not a release
approval or independent verification. Modern code lives in
[`brynja-crypto/src/hkdf`](../crates/brynja-crypto/src/hkdf.rs); historical SHA-1
compatibility lives in the separate
[`brynja-legacy-hkdf`](../crates/brynja-legacy-hkdf/src/lib.rs) crate. Existing
hash/HMAC evidence is not promoted into evidence for this composition.

The finite requirements and their scoped check IDs are:

| Requirement | Enforcement | Evidence (`hkdf/` unless stated otherwise) |
| --- | --- | --- |
| Explicit algorithm identity | Sealed six standard SHA-2 identities; typed PRKs cannot change identity. SHA-3, general SHA-512/t and custom implementations are excluded | `ownership`, `derivation` |
| Explicit legacy separation | Concrete SHA-1 PRK; Extract and import require `LegacyUse`; no MD5 HKDF, TLS labels or modern fallback | `legacy_hkdf/ownership`, `legacy_hkdf/derivation` |
| RFC 5869 Extract/import | Extract produces full HashLen; absent salt uses HashLen zero bytes; explicit empty salt is accepted. Import requires at least HashLen and is not entropy extraction | `derivation`, `legacy_hkdf/derivation` |
| Complete bounded Expand | Exactly the requested bytes, at most 255 full digest blocks; chained full HMAC outputs, counters 1..255, no wrapping. Zero output performs no HMAC | `parameters`, `derivation`, both `bounds-proof` checks |
| TLS label framing | Big-endian u16 output length, exact `tls13 ` prefix, unprefixed label length 1..249, context length 0..255; at most 514 encoded bytes. `expand_tls13` rejects encoded/output length mismatch before admission; `expand_label` delegates to it. No NUL, normalization or implicit transcript hash | `parameters`, `derivation`, `bounds-proof` (public predicates only) |
| No overlapping mutable output | Safe borrowing excludes exact and partial input/output overlap; disjoint slices of one allocation work | `ownership`, `label-aliasing`, `derivation`, legacy ownership/derivation |
| Public rejection atomicity | Length/label validation precedes destination admission; rejected destination is unchanged, not zeroed | `parameters`, both `derivation` checks |
| No partial admitted output | Core initialization guard clears the entire destination on later errors/recoverable unwind; only complete ownership is returned | both `fault-cleanup` and `optimized-fault-cleanup` checks |
| Secret lifetime | Affine local PRK/output owners clear caller regions on Drop or consuming `clear`; empty output returns no clearing receipt. Private full-block and TLS scratch clear while live. Imported/source buffers and exported copies remain caller-owned | both ownership, derivation, Miri lifecycle and fault-cleanup checks |
| Bounded dynamic memory/lifetime analysis | Existing derivation and fault suites under ASan/LSan; exact disjoint-storage/unwind and selected three-block fault cases under Miri, with validity checks enabled | both `asan-derivation`, `asan-fault-cleanup`, `miri-lifecycle` and `miri-fault-cleanup`; [scope and exclusions](evidence-index.md#hkdf-dynamic-analysis-scope) |
| Public-owner destruction dispatch | Real public PRK/output consumers pass exact pointer and extent to core Drop on normal/recoverable-unwind paths; x86_64 Rust 1.90.0/1.99.1, abort/unwind; core cleanup delegated, operation scratch and compiler copies excluded | both `owner-dispatch` checks; twelve broken emitted-output controls per build |
| Operation-local scratch dispatch | Named production Extract/Expand, multipart Expand and modern TLS label scratch must dispatch full-region clearing before normal/error/recoverable-unwind exits; x86_64 Rust 1.90.0/1.99.1 abort/unwind; HMAC/core internals and compiler copies excluded | both `operation-scratch` checks; 180 modern and 25 legacy rejected mutations per build |
| Bounded host timing diagnostic | Equal-length zero/FF secret contrasts, independent correctness preflight, balanced order, retained samples and fail-on-alarm; no retry-to-pass or constant-time claim | both `timing-screen` checks; 36 modern and five legacy campaigns on Rust 1.99.1 Linux x86_64 |
| Portable bounded storage | No heap allocation or OS/backend selection; modern expansion has two 64-byte scratch arrays, TLS adds 514 bytes, legacy expansion has two 20-byte arrays, plus transitive HMAC state | both `no-std-thumb` checks; source review, not a total-stack bound |

The `label-aliasing` registration asserts only that the two external encoder
and overlapping label/output examples fail to compile. Stable rustdoc does not
check their annotated E0624/E0502 codes: an unrelated compile error can also
satisfy a compile-fail example. These tests are not diagnostic-specific proof
of encoder privacy or borrowing rejection. The enforcement is the crate-private
method and Rust's safe borrowing rules; the six internal wire-format tests and
positive derivation tests exercise the supported paths separately.

`optimized-derivation` and `optimized-fault-cleanup` reuse existing tests under
Rust 1.99.1 release optimization. Cargo's test harness supports recoverable
unwind even though the workspace normal release profile requests abort. Passing
these tests does not establish cleanup after abort or an optimizer-independent
memory-erasure guarantee. The Kani harnesses cover public predicates, not HMAC
or full derivation correctness; consult `show COMPONENT CHECK` for exact scope.
The [derivation invariant review](evidence-index.md#hkdf-derivation-invariant-review)
records full-tag chaining, counter/output accounting, destination admission and
ownership transfer. It is an author review with delegated HMAC/core premises,
not a complete derivation proof or independent assessment.

The composition branches on public lengths, block counters and fallible status;
it introduces no secret-byte comparison or secret-indexed lookup. This is a
source-level observation, not emitted-code or statistical timing qualification.
The separate [host timing screen](evidence-index.md#hkdf-host-timing-observations)
recorded no alarms for its two synthetic patterns; this finite observation does
not establish secret-independent timing or waive further security review.
The [operation-by-operation review](evidence-index.md#hkdf-source-level-side-channel-review)
records public decision inputs and delegated assumptions; byte-dependent
populated-scratch instrumentation exists only in test builds. `Tls13Label`
borrows caller-owned metadata, not a clearing secret owner. Its Debug output
contains lengths only, never label/context bytes. Copy duplicates the borrows;
callers retain responsibility for clearing any sensitive label/context storage.
Input lengths and selected identities are not hidden. Work is proportional to
the input and requested block count; Expand processes `info` again for each
block. HMAC is re-keyed for each block: an imported PRK longer than the HMAC
block size is hashed again up to 255 times. Imported PRK length, IKM, salt and
info have no HKDF-specific work quota. Callers must bound untrusted input sizes,
requested output and request frequency. There is no
RNG, nonce allocator, cancellation callback, provider token or protocol state.

Applications remain responsible for entropy, salt selection, protocol/role
binding, domain separation and clearing their own copies. Import cannot detect
a weak or non-pseudorandom PRK. Labels alone do not implement a TLS key schedule,
authenticate a transcript or admit every SHA-2 identity to a TLS cipher suite.
This API is not password hashing, protected/resident memory or FIPS validation.
Empty output remains supported; a protocol requiring a nonempty key must enforce
that at its boundary. `Tls13Label::encode` is crate-private; callers cannot
obtain its raw encoding through this API and accidentally bypass the checked
expansion path. Raw `expand` still accepts arbitrary caller-supplied info; it
does not interpret or validate manually constructed TLS encodings. Use
`expand_tls13` for an existing label or
`expand_label` to construct one from the destination length. These helpers remain
generic over the six supported SHA-2 identities, not TLS cipher-suite admission.
PRK `expose` is an explicit export boundary: copied bytes are not erased by
clearing the owner. `clear` permits sequencing before the next operation, but
does not prevent callers from forgetting/leaking an owner instead.
Owners intentionally remain `!Send`/`!Sync`. Create, use and clear them on the
same worker, or within a thread-local async task; do not copy secret bytes merely
to satisfy a multithreaded executor's `Send` bound. A cross-thread key service
needs its own reviewed ownership and lifecycle boundary. `expand` takes one
contiguous `info` slice; `expand_parts` accepts an ordered list of borrowed slices
without allocating or copying a concatenation buffer. Empty parts contribute no
bytes, and part boundaries do not add separators: `[ab, c]` and `[a, bc]` are
equivalent. Protocols must supply unambiguous field framing themselves and bound
part count (including empty parts), total input length and output length to
control work. Input storage remains caller-owned and needs its own clearing if
sensitive; it need not outlive the derived output owner. Reusable keyed HMAC
state remains a potential performance extension, not an existing capability.
Forget, abort, termination, double panic, register/spill/compiler copies, paging,
dumps and physical-memory recovery remain outside Drop-based clearing claims.

Current observations are in the [tracker report](VERIFICATION_RESULTS.md);
remaining qualification is in the [0.26.0 plan](RELEASE_PLAN.md#v0260---complete-hkdf-and-tls-labels).
These controls create no repository-wide rerun or release gate.

## Isolated legacy MD5

v0.24.19 adds a separate no_std MD5 leaf, with no modern facade, protocol or
FIPS edge. Both API profiles clear five source-owned regions; hardened output
requires typed secret ownership or explicit public declassification. Checked
u128 accounting preserves RFC 1321's low-64 little-endian length rule beyond
2^64 bits. RFC vectors, independent bit comparisons, pre-mutation errors,
Drop/unwind cleanup, compiler contracts and modern-graph injection tests cover
the boundary. Always-on buffer guards fail before writes on impossible private
state, with fault injection in debug and optimized builds. MD5 stays
collision-broken and In progress until later family acceptance. See
[MD5 assurance](legacy-md5.md).

## Isolated legacy SHA-1

v0.24.18 adds only a direct legacy leaf, never a modern default, facade,
protocol or FIPS edge. Collision warnings accompany every public entry point.
Ordinary and sealed hardened APIs share one six-region clearing owner; typed
secret output and explicit public declassification are distinct. Private-state
Drop, consuming failures, checked length, canonical bit tails, complete output
clearing, exact compiler cleanup flow, official vectors, independent bit oracle
and bounded assurance input are policy checked. Hash-table completion remains
pending the later final family acceptance. See [SHA-1 assurance](legacy-sha1.md).

## Conformance-fixture isolation

The standalone `assurance/sp800185-public-api` workspace explicitly enables
KMAC's `conformance-testing` feature to exercise standards-valid short and empty
keys. Cargo features unify within that build graph, including dependencies
reached through its facade; this does not enable the feature in a separate
ordinary application build. The normal constructors still enforce key strength
even when the extra conformance constructors are available.

Future reviewers must preserve this workspace boundary and keep the feature
out of default production dependency paths. Moving a conformance fixture into
the main workspace requires rechecking resolved features and the default-build
compile-fail test in `scripts/kmac/check-kmac-conformance-gate.sh`. An application
that explicitly enables the feature also exposes the conformance APIs; the
workspace boundary is not a restriction on downstream opt-in.

## Control inventory

Status: v0.20.0 published; milestones through v0.24.33 signed. v0.24.34 is in progress, starting with [impact-selected verification and full-run approval](focused-assurance.md). Hardened SHA-2 acceleration remains pending; no new secret-bearing CPU API or publication is claimed.

| Control | Foundation enforcement |
| --- | --- |
| Dependency surface | Exactly one external package is admitted: exact first-party `sanitization 2.1.1`, reachable only through separately selected `brynja-sanitization`, with package/source hashes, no default or selected feature, no transitive package, inherited unsafe inventory, online freshness, and broken-fixture enforcement; every other external package is rejected |
| First-party Rust cryptography | The permanent golden rule requires every Brynja primitive, construction, key operation, protocol cryptographic operation, CPU backend and FIPS service to be implemented from first-party Rust source; policy rejects foreign/native source and binary artifacts, build scripts, build dependencies, Cargo native-link metadata, foreign ABIs, native link attributes and included native binaries, with nine broken fixtures; separately gated Rust intrinsics or inline assembly remain Brynja-owned symbols, never external modules |
| CI tool provenance | Exact versions and independently pinned `.crate` SHA-256 hashes are verified before installing security and SBOM tools |
| Unsafe Rust | Workspace lints deny it by default; the [source-hash-bound module inventory](../scripts/repository/unsafe_inventory.py) is authoritative. The [checker](../scripts/repository/unsafe_policy.py) enforces the modern and isolated legacy boundaries. Every unregistered unsafe site is rejected; the documentation checker compares the stated unsafe-policy count with that inventory |
| `no_std` | Portable production leaves remain `no_std`; separately selected hosted adapters use `std` outside default and bare-metal graphs |
| Package classification | Committed package policy inventories exact direct, optional, external, feature, target, source and publication boundaries for every workspace package |
| Modern/legacy isolation | No-default and all-feature graph validators reject either facade reaching the other package class, research, or repository tooling |
| TLS version isolation | Both resolved graphs require the evergreen router to reach separate TLS 1.2 and TLS 1.3 engines while QUIC reaches only the recordless TLS 1.3 handshake |
| Review size | Source files over 500 lines fail checks |
| Toolchain | Rust 1.98.1 release pin plus explicit 1.90.0-1.98.1 matrix; Kani 0.68.0 is separately paired with Rust 1.90.0 and cannot constrain or redefine normal builds |
| Assurance harness | First-party deterministic mutation/replay and canonical external-process differential runners enforce public-test-input, case-count, timeout, simultaneous output, no-shell, parser, class, adapter-count, and mismatch boundaries; campaign OS sandboxing remains an explicit caller duty |
| Bare metal | Complete all-feature workspace compiles on ARMv7E-M, RV32IMAC, and x86_64 OS-less targets without claiming runtime or platform services |
| External assurance tools | Exact Kani, AFL++, honggfuzz, Miri, and sanitizer version/revision pins are machine checked and forbidden from Cargo manifests; every local pre-tag gate executes Miri smoke coverage for all registered groups and full coverage for the changed dependency closure, while root assurance drift and every crates.io checkpoint force all Miri groups; full AddressSanitizer and Kani remain tag requirements; bounded GitHub CI validates scripts, pins, scope selection, coverage bindings, mutations, and emitted-code evidence without rerunning the long dynamic suites; policy-only or skipped evidence is never a proof |
| Standards | Exact HTTPS identities with redirect rejection, independently reviewed non-self-replacing pins, bounded responses, DTD/entity rejection, 104 immutable RFCs, 18 local-only NIST/ITU/RISC-V authorities, exact RFC-index and eight IANA snapshots, 294 reviewed errata decisions, complete updated-by/obsoleted-by closure, and one deterministic 130-authority lifecycle register separating upstream from Brynja state; errata HTTP 200 responses require recognized records or exactly one official empty marker; schema-2 content-identified observations remain archived and reviews bind exact authority, affected objects, real roadmap work, repository evidence, and passing exceptional reports; private exclusive release artifacts, stable publication projections, retained unresolved drift, reviewed detection of RFC 9846 errata 9157 and 9161, final 2026-09-03 zero-unresolved-drift live evidence, lifecycle regression fixtures, weekly/manual read-only observation, and release-time live rejection cannot automatically alter requirements, code, classification, publication, or security claims |
| Protocol surfaces | Deterministic classification of 132 semantic decisions, 195 nested registries, and 4,132 individual records across all eight pinned IANA collections with exact source-ledger binding, disposition, milestone, code target, test target, and broken-fixture enforcement |
| Cryptographic API and secret-state closure | All 132 semantic capabilities receive 22 exact safe-API dimensions, one reviewed profile and milestone owner; eight current, five registered capability, and 73 planned secret owners distinguish verified Rust declarations from design-only targets; eleven owner-specific compiler contracts validate exact private owner shapes and sanitizer signatures, while fourteen optimized-MIR caller targets are enforced on Rust 1.90.0 and 1.98.1; future registrations exactly match an independent canonical record, never record-supplied cleanup expressions, while separate exact-coverage maps require unique owner-specific tests and complete caller/sanitizer identities; a dedicated MIR verifier requires one exact non-unwinding sanitizer receiver definitely derived from `_1`, tracks possible aliases through branches, loops and sanitizer-result projections, rejects return-place escape, projected writes, alias escape, unmodeled and post-cleanup effects, validates complete CFG identity, and requires cleanup dominance over every reachable normal and unwind exit; fully qualified calls and lexical raw/cfg/macro/same-name plus MIR mutations prevent parser confusion; per-operation output, failure and authentication contracts, twenty-five structural and twenty-two secret-output mutations, and a standalone zero-dependency `no_std` contract reject remaining omissions, forged hardened capability, ordinary-state substitution, information-flow drift, partial secret retention and missed Drop or recoverable-unwind cleanup |
| Failure domains | All 256 alert registry bytes retain assigned, reserved, or unassigned identity; local alert selection is protocol-version-aware; close and cancellation cannot enter `TlsFailure`; failure envelopes accept no arbitrary text or bytes and implement no formatting traits |
| Numeric and resource domains | Private-field compile-time bounds, checked arithmetic, distinct count/length types, fail-closed pointer-width conversion, non-wrapping sequence/epoch advancement, named single-assignment immutable budget construction with typed duplicate/incomplete-domain errors and without positional arguments, defaults, or mutable setters, and limit-value-free typed exhaustion are enforced by exhaustive small-domain matrices, every-domain duplicate and omission tests, boundary tests, representation tests, a workspace-wide overlong-argument lint, and compile-fail doctests |
| Borrowed read cursor | Private input/position state, checked end offsets, bounds-checked slice access, exact dynamic/typed/fixed-array borrowing, success-only advancement, consuming trailing-data checks, non-clonable and non-formattable cursor state, and value-free errors are enforced by every-position/request matrix tests, truncation at every byte, every trailing suffix, overflow/zero-length/identity/storage tests, compile-fail doctests, and the workspace no-indexing lint |
| Transactional write cursor | Private output/position state, exclusive caller-buffer borrowing, checked complete-range and aggregate-part preflight, exact single-slice/multi-part/repeated-byte mutation, success-only advancement, byte-for-byte failure preservation, immutable written-prefix inspection, consuming exact-capacity completion, non-clonable and non-formattable cursor state, and value-free errors are enforced by every-position/request matrices, whole-buffer sentinels, multi-part, overflow, zero-length, empty-output, identity/storage, compile-fail, `no_std`, and no-indexing tests |
| Workspace and arenas | Named single-assignment secret/plaintext/transcript/certificate/output layout, checked aggregate length, exact backing-length admission, one safe fixed-order split, sealed zero-sized compile-time domain identities, named simultaneous domain borrows, monotonic complete-range allocation, per-domain high-water and successful non-empty allocation counters, retained-byte complete-initialization duty, byte- and accounting-transactional failures, private non-clonable/non-formattable state, and value-free errors are enforced by every-domain duplicate/omission checks, exhaustive small layouts, every-position/request matrices, overflow/exhaustion/zero-length/sentinel/pointer-identity/isolation/representation tests, compile-fail exclusive-borrow/domain-swap tests, `no_std`, and no-indexing policy; domain names classify raw storage only, certificate storage is not private-key storage, and sensitive consumption is prohibited until v0.10 lifetime states and the v0.11 proven destruction primitive exist |
| Secret lifecycle | The v0.10 abstract contract retains all-target destruction duties and failed-Drop handling; v0.11 separately owns one complete caller allocation by exclusive borrow, clears old bytes before write-only sequential initialization, admits read access only after exact completion, and clears the complete region on incomplete finish, both Drop paths, or explicit clear |
| Owned-memory zeroization | One private per-byte volatile-store loop plus compiler barrier is checked at MIR, LLVM IR, and assembly levels across eleven stable compilers and nine targets, with pinned Miri and AddressSanitizer; the exact claim excludes registers, copies, caches, DMA-visible copies, dumps, suspend images, physical memory, concurrency, forgotten owners, and termination |
| Constant-time foundation | Private normalized one-byte `Choice` and `CtMask` values, one named public declassification, and equality/selection/swap over unsigned words and compile-time-sized byte arrays are enforced by exhaustive tests, compile-fail examples, hash-locked source policy with fourteen broken fixtures, mask optimization barriers, and optimized LLVM/function-body assembly witnesses across eleven stable compilers and nine targets; target-specific checks reject non-array conditional branches, non-public fixed-array branches, and direct RV32 Choice-register branches or memory addressing after argument-register alias canonicalization and classification of all eighteen conditional forms, with ten focused assembly fixtures; dynamic slices, secret-dependent lengths, signed values, arbitrary composition, timing measurement, proof, and microarchitectural guarantees remain excluded |
| Provider authority | Nineteen direction-specific operations including separate MAC generation/verification, immutable single-assignment capabilities, named transactional installation, frozen caller resource/work limits, mandatory nonempty destruction duties, opaque borrowed handles, exact-operation authorization, exact installed-provider retention, immutable version-neutral request metadata, verification byte-output prohibition, no request-side result constructors, monotonic provider-owned work charging, and pre-effect resource checks are enforced by nine behavioral tests, six compile-fail examples, a hash-locked four-file policy and thirteen broken fixtures; registry search, fallback, mutable request output, provider-native IDs, caller-supplied work, upstream platform dependency, platform effects, algorithm policy, and FIPS approval remain excluded, while pending lifecycle is owned separately by the v0.16 upstream contract |
| Entropy and secure randomness | Affine exact-purpose raw input, declared strength capacity, exact lengths, non-cloneable initialized state, runtime-generation/fork binding, bounded successful-request reseed, transactional caller-owned output, complete clearing, retryable/permanent faults, terminal quarantine, and mandatory explicit/Drop destruction-failure handling are enforced by core and deterministic-fixture tests plus a SHA-256-bound source policy and nine broken fixtures; arbitrary bytes gain no entropy-quality or FIPS claim, and no DRBG, algorithm, OS RNG, FFI, platform source, or production test provider exists |
| Wall and monotonic time | Separate canonical signed Unix wall values and opaque generation-bound monotonic instants prevent domain interchange; checked duration, carry, borrow, range, direction, generation, purpose, and deadline arithmetic, explicit value-free unavailability, equal-tick admission, terminal rollback latching, redacted ticks, deterministic unpublished sources, compile-fail examples, exact source hashes, and nine broken fixtures enforce the boundary; no OS clock, PKI validation, timer engine, ticket service, replay store, cryptographic result, or FIPS evidence exists |
| Pending operation lifecycle | Exact certificate-path, external-signature, and accelerator-eligible admission requires the same installed provider's identity, poll/cancel capabilities, and applicable destruction targets; identity is rechecked after every effect-free phase, including guarded preparation immediately before activation, provider-derived effect-free nonzero costs are authoritatively charged before a non-forgeable permit exists, effect-free preparation creates inert local state that the lifecycle owns before borrowed activation may create external resources, affine no-state retries preserve ownership, activation/resume/cancel/destruction borrow lifecycle-owned opaque state across unwinding, checked effect/backpressure limits fail closed, and completion/cancellation/provider-failure/exhaustion/Drop consume destruction authority covering frozen external-key, accelerator, cache, DMA, and other duties before an authoritative terminal result exists; sixteen deterministic/adversarial tests, four compile-fail examples, exact source hashes, twenty-one broken fixtures, and mandatory failed-Drop handling enforce the upstream contract without implementing any provider, key store, accelerator, algorithm, platform effect, FIPS service, or independent-verification claim |
| FIPS-aware provider architecture | Broad operation-category sets classify every current installed-provider capability explicitly non-approved; every nonempty approved set fails until exact algorithm, parameter, backend and usage identities span execution; nonzero build digests, one exact module-owned scalar/accelerated environment and feature bundle, explicit SSP flow and provider-derived destruction duties freeze without admitting ordinary sealed-provider identity, `BackendPolicy`, opportunistic dispatch, std detection or the std CPU adapter; an explicit trusted application-implementable runner receives the mandatory integrity/KAT plan but grants no execution or approved status, while v0.183.0/v0.185.1 require an opaque unforgeable module-owned attestation issued only by complete final-image tests before either can become reachable; private guard Drop, reentry, rejection, impossible transition, generation exhaustion and catastrophic events permanently fail the caller-owned session; this latch is intentionally session-scoped while no service is approved or executable, and v0.185.0 requires module-wide sibling-proof failure before that changes; non-cloneable thread-bound informational service indicators report operation, disposition, provider and health generation, authorize no execution, expose no broad provider handle and become stale after failure; six behavior groups, four compile-fail examples, exact source hashes and twenty-four broken fixtures enforce the boundary without implementing a module, algorithm, provider effect, self-test algorithm, CPU kernel, build reproduction, SSP effect, CMVP submission, certificate, official validation or independent verification |
| Mandatory security outcomes | Sealed type-level domains distinguish all seventeen planned decision classes; one allocation-free caller-owned authority permits one checked-generation-bound incomplete decision and returns exhaustive accepted, approved, non-approved, rejected, pending, canceled, failed, or terminal results; public resolutions cannot forge accepted or approved authority, future positive paths require sealed exact-subject evidence, resolved non-terminal work remains `AwaitingCommit` until an opaque disposition-specific result is explicitly committed, accepted/approved/non-approved/rejected/canceled/failed values cannot be interchanged, rejection/failure reasons are read-only, commit checks the exact disposition retained by the authority, dropping pending work or an outcome permanently fails closed, mandatory self-test failure latches terminal integrity failure, and explicit terminal decisions cannot claim ordinary success; external-key success consumes one non-cloneable thread-bound authority/generation token for the external-store target and duplicate, substitution, provider-failed, or abandoned completion fails closed; fourteen behavior tests, seven compile-fail examples, six reviewed hashes, the 500-line ceiling, and twenty-nine broken fixtures enforce no std/alloc/unsafe/FFI/provider-effect/audit-event crossing without implementing policy, authentication, protocol selection, ticket, replay, ECH, provider effects, external storage, cryptography, protocol engines, independent verification, or FIPS validation |
| Observational security events | Opaque events can only duplicate typed v0.18 pending/outcome values or non-ready snapshots; closed event data contains exact available decisions, dispositions, or terminal reasons but no authority generation, secret, handle, identity, plaintext, transcript, PSK identity, ticket, ECH inner name, arbitrary string, byte payload, or stable cross-connection identifier; records are explicitly untimestamped until one caller wall/monotonic timestamp is supplied and cannot be relabeled; a fixed-capacity caller-owned FIFO has deterministic order, no callback/I/O/retry/wait/effect path, immediate full/zero-capacity loss, and exact-until-saturated visible drop accounting; ten integration tests, two internal tests, three compile-fail examples, four reviewed hashes, the 500-line ceiling, and twenty-two broken fixtures enforce that missing, ignored, delayed, duplicated, or dropped events cannot authorize, commit, complete, latch, alert, mutate, or obscure mandatory state and that no sink, delivery, persistence, serialization, protocol, cryptographic, independent-review, or FIPS claim exists |
| TLS and DTLS record framing | One `no_std`, allocation-free shared crate accepts only an externally selected typed TLS 1.2, TLS 1.3, DTLS 1.2, or DTLS 1.3 policy; borrowed parsers and transactional caller-buffer encoders preserve permitted wire bytes, enforce profile-specific header constants and bounds, reject malformed/truncated records and RFC 6520 Heartbeat in every modern profile, and categorically reject TLS 1.3 application data from unprotected wire records; it cannot negotiate, downgrade, decrypt, authenticate, reconstruct DTLS sequence numbers, enforce replay, perform I/O, or transition a handshake; eighteen behavior tests, three compile-fail examples, seven reviewed source hashes, the 500-line ceiling, and thirty broken fixtures enforce the boundary |
| Bounded DER framing | One safe-Rust `no_std`, allocation-free, non-recursive reader borrows exact header/content/encoded slices and emits primitive, constructed-start, and balanced-end events under immutable input, depth, node, child, identifier, length, value, work, and fixed-stack ceilings; canonical low/high tags, definite minimal lengths, universal end-of-contents rejection, pre-access parent-boundary checks, checked offsets, parent containment, and failure-atomic position are enforced by fourteen tests, three compile-fail examples, an exhaustive 65,536-input two-octet corpus, six reviewed hashes, the 500-line ceiling, and thirty-three broken fixtures; the scheduled assessment's Low semantic-boundary oracle is remediated and repository-owner retest passed with zero open findings; type-specific ASN.1 canonicality, SET ordering, X.509, cryptography, authentication, independent verification, and FIPS validation remain absent |
| Canonical ASN.1 values | Borrowed safe-Rust validators enforce exact DER BOOLEAN, minimal two's-complement INTEGER, BIT STRING padding, OCTET STRING, minimal terminated base-128 OID arcs, admitted restricted/Unicode strings, real UTC/GeneralizedTime calendars, nested SEQUENCE, direct-tag-ordered SET, and padded-octet-ordered SET OF under the existing immutable DER limits; nine behavior groups include exhaustive 256-value Boolean and 65,536-value bit-padding/OID corpora, six compile-fail examples, ten reviewed hashes, the 500-line ceiling, and forty broken fixtures; schema decoding, DEFAULT omission, escape-bearing ISO 2022 strings, AlgorithmIdentifier, X.509, cryptography, authentication, independent verification, and FIPS validation remain absent |
| CPU backend authority | Sealed backend identities and exact feature/operation profiles remain observational until opaque measured-artifact/environment evidence and a direct trusted-provider KAT bound to the exact session and instance yield thread-bound active authority; caller-owned no-atomics state, monotonic health/runtime generations, permanent quarantine, exact-operation revalidation, exact-session CPU leases, sealed context/guard/kernel traits, migration exclusion held across direct execution, CPU/hart, migration, complete-feature and OS/architecture-state revalidation, post-callback logical revalidation, explicit opportunistic fallback, and fail-closed required/validated policies are enforced by thirteen behavior groups, eleven compile-fail examples, exact source hashes, and twenty-three broken fixtures; public instance/lease/context/guard/kernel construction, application callbacks, CPU probing, ISA kernels, unsafe code, global caches, performance admission, provider effects, and FIPS validation remain excluded |
| CPU acceleration boundary | The default-off `static-execution` feature exposes six ordinary raw kernels: x86 SHA-256, x86 SHA-512, x86 AVX2 Keccak, Arm SHA-256, Arm SHA-512 and Arm SHA3 Keccak. `static_execution::Authority` requires the complete compiler feature bundle, the specialized executable platform contract and a direct kernel KAT; sessions enforce health, generation and unchanged rejected outputs. Default hash constructors remain portable. Original high-level/detection routes remain unadmitted, with no hosted, hardened, legacy or RISC-V activation. See the [static execution contract](static-cpu-execution.md); this does not establish independent review, FIPS validation, migration safety or erasure |
| Complete SHA-2 public usability | One standalone allocation-free `no_std` downstream consumer exercises all six leaf and facade algorithms over 30 byte one-shot, 36 irregular-streaming, 18 arbitrary-bit, and twelve hardened public/secret expectations, exact identities, widths, byte/bit exhaustion, typed secret clearing, and five-candidate accounting; 240 selected official NIST CAVP bit records cover every final width and critical boundary, while a separately implemented bounded oracle supplies 1,008 differential results; the consumer repeats from a safely extracted exact 16-package offline archive closure with version-only dependencies and an empty Cargo home, and adversarial fixtures reject digest corruption, ambiguous bits, incomplete ordinary/hardened APIs or documentation, wrong widths or backend counts, evidence features, and missing package source; six sealed hardened states additionally bind eight owner regions to exact compiler-resistant cleanup evidence; no CPU admission, independent review, FIPS validation, or final family-completion claim follows |
| Portable FIPS 202 SHA-3 and SHAKE | Unpublished `brynja-hash-sha3` provides all six ordinary and distinct sealed hardened byte/arbitrary-bit identities plus complete cSHAKE128/cSHAKE256 over private safe-Rust Keccak-f[1600] implementations; hardened fixed and absorb/reader typestates own thirteen byte-backed sponge, input/output, lifecycle, staging, cSHAKE-metadata and permutation-scratch regions, require explicit public declassification or affine typed-secret output, clear complete secret destinations on failure/Drop, and prohibit accelerated dispatch without cleanup evidence; scalar lane/counter conversion and registered staging avoid source-created secret byte arrays; official examples, 76 NIST CAVP records, million-byte streams, rate/suffix boundaries, input and multi-squeeze partitions, 328 byte, 440 FIPS 202 bit and 480 cSHAKE arbitrary-bit independent differentials, twenty Kani bounds, Miri, AddressSanitizer, downstream `no_std`, Rust 1.90/1.98 exact MIR cleanup resolution and development/release MIR/LLVM/assembly checks pass; mutation policy rejects secret byte-array temporaries, cSHAKE metadata outside the owner, unsafe/FFI/allocation, unsealed or missing APIs, absent lifecycle/output tests and cleanup drift; high-level accelerated SHA-3 dispatch remains unadmitted (raw static execution is separately exposed above), while compiler-created/register/cache/dump cleanup, independent review, FIPS validation, complete SP 800-185 family acceptance and publication remain absent |
| KMAC and KMACXOF | Unpublished `brynja-mac-kmac` provides complete KMAC128, KMAC256, KMACXOF128 and KMACXOF256 over the exact hardened cSHAKE owner; strength-enforcing constructors are the only default surface while weak/short exact-conformance entry points require an explicit assurance-only feature; opaque fixed tags, constant-time verification, typed-secret-default XOF output, explicit public declassification, arbitrary-bit input/output, checked counters, affine terminal states and registered key-encoding metadata cleanup preserve the complete standards-valid domain without creating an approved-service claim; embedded cSHAKE finalization uses an in-place mutable transition, replaces the owner with cleared storage and compiler-resistantly wipes the exact vacated source allocation instead of extracting an inline option; extraction or explicit wiping first irreversibly vacates the wrapper, and every subsequent preflight, update or finalization attempt returns `StateConsumed`; internal and downstream reuse tests plus Rust 1.90/1.98 MIR ordering evidence bind that state-machine boundary; all twelve official NIST samples, 256 separately composed arbitrary-bit oracle cases, malformed-input rejection, package-external bare-metal use, compile-fail feature isolation, twenty-two cumulative Kani bounds, Miri, AddressSanitizer and timing evidence are policy bound; callers must enforce protocol-defined candidate-tag length limits before verification; no accelerated KMAC route, independent review, FIPS validation, publication or complete SP 800-185 family claim exists |
| TupleHash and TupleHashXOF | Unpublished `brynja-hash-tuple` provides all four fixed/XOF strengths with structural whole and affine exact-length streaming item boundaries, byte and canonical arbitrary-bit items/output, ordinary and hardened owners, typed secret output, compiler-resistant lifecycle cleanup, twelve official samples, 256 independent differential cases, package-external acceptance, Kani, Miri, AddressSanitizer and Rust 1.90/1.98 MIR/LLVM/assembly evidence; it remains independently unverified, not FIPS validated and unpublished |
| ParallelHash and ParallelHashXOF | Unpublished allocation-free `no_std` `brynja-hash-parallel` provides all four fixed/XOF strengths with exact positive `B`, empty and partial leaves, byte and canonical arbitrary-bit input/customization/output, sequential caller workspace, ordinary and hardened ownership, typed secret output, exact indexed jobs and fail-closed ordered collectors; a separate zero-third-party-dependency `brynja-hash-parallel-std` adapter requires positive worker and maximum-leaf budgets, admits only one operation at a time per executor, checks cancellation before allocation, reuses storage bounded by concurrent workers, recovers from OS thread-launch failure, deterministically joins all started workers, contains worker panic and clears complete leaf storage without entering defaults, facades, bare metal or FIPS graphs; all twelve official samples, 256 independent arbitrary-bit cases, package-external acceptance, lifecycle compiler evidence, Miri, AddressSanitizer and Kani are policy bound; v0.24.16 additionally freezes the complete fourteen-identity portable family contract; it remains independently unverified, not FIPS validated and unpublished, and cross-backend/native-parallel closure remains at v0.24.17 |
| CPU evidence admission | Hash-bound machine policy registers five native and three supplemental QEMU lanes, thirteen harnesses, eleven admission-register candidates plus two explicit scalar-only decisions, exact recorded provenance, measured-binary and machine-readable artifact fields, repository-wide LF checkout, signed-64-bit-only JSON parsing, backend-specific ABI/operating-state equality, 90-day freshness, one-logical-CPU runs, balanced benchmark order, noise, speedup, code-size and cold-start budgets, and explicit statistical residual risk; clean-commit private AMD, Intel, M2, and AWS Arm observations remain non-authorizing, while the registered RISC-V host is explicitly non-qualifying; a persistent local/SSH manager rejects lane, source, transcript, instruction, symlink and checksum substitution; recorded owner metadata and hashes are not authentication, so original candidate admission records remain non-authorizing until a reviewed trusted-runner verifier and every performance, migration and side-channel gate exists; a deterministic zero-admission ledger, 55 schema plus ten runner broken fixtures, and a dependency-free `no_std` scalar/mock state fixture reject checkout-byte drift, self-asserted results, artifact semantic drift, oversized/float/non-finite JSON, disabled or meaningless vector state, fabricated native labels and vendor/model substitution, stale or mixed-CPU evidence, non-finite/noisy/biased measurements, resource-bound violations, QEMU promotion, required-mode fallback, KAT/quarantine/differential failures, and unavailable-runner support claims |
| Sanitization adapter | One separately selected non-copyable fixed-size wrapper provides closed construction/replacement errors, redacted diagnostics, closure-scoped inspection, explicit clear, and named exact-length copies to/from Brynja regions; metadata and lock policy reject facade, engine, legacy split, feature, transitive-package, `zeroize`, and FIPS-boundary activation, while behavior, compile-fail, differential, Miri, and emitted-code tests cover the boundary |
| Test-only key logging | All pinned RFC 9850 labels and three line endings are implemented transactionally only in permanently unpublished `brynja-test-support`; workspace metadata and negative fixtures reject every production dependency, optional dependency, feature, target edge, publication flag, and resolved-graph path to the package |
| Normative requirements | 172 stable identifiers bind exact source, section, status, errata, authority role, strength, applicability, decision, mapping scope, owner, lifecycle, revision, assurance invariants, work bound, residual risk, target, positive and negative tests, and evidence gap; the generated closure covers all 130 currently locked authorities, 1201 ordered non-RC roadmap rows, and 4,459 current surfaces, with the OpenPGP and newly expanded family-completeness rows fail-closed behind explicit authority admission, and includes 51 residual requirements, 33 residual authorities, 182 reviewed residual normative sections, 165 mapped sections, 17 explicit exclusions, and 792 formerly uncovered surfaces; immutable history and 113 requirement fixtures plus four surface-security fixtures reject omissions, undeclared evidence dispositions, orphaned cross-bundle delegations, semantic RFC 6066 laundering, TLS 1.2 authority omissions, wire/configuration conflation, non-reciprocal or boundary-mixed surface groups, wrong protocol ownership, actionable source-blocked legacy requirements, blanket section inheritance, drift, role errors, stale revisions, illegal transitions, unrelated mappings, weak bounds, missing anchors, rights gaps, stale mutable guidance, orphaned plans, repository-escaping targets, and premature claims |
| Authority refresh and rights | Every local NIST/ITU/RISC-V source is local-only with an explicit distribution review; all eight mutable IANA registries and all 18 admitted local publication identities have exact content and lifecycle monitoring, with dedicated implementation-freeze owners for the seven mutable NIST inputs; the resolved hybrid-source record and blocked legacy-source-rights and FIPS-validation baselines remain machine-readable |
| Hybrid admission | Final RFC 10024 and final IANA assignments admit planning authority for exactly X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 at v0.174.0; no implementation is present, and drafts and private values remain forbidden |
| Tags and releases | Every roadmap version requires a signed commit, complete automated tag gate, clean GitHub and CodeQL, explicit authorization, exact immutable signed annotated tag, release notes, and SBOM; scheduled or exceptional public checkpoints additionally require a backwards-looking cumulative PASS/PASS report with zero open findings and a strict publisher-context gate |
| GitHub protection | Active machine-checked main ruleset requires signed linear history, review and CodeQL while retaining explicit accountable owner/admin bypass |
| CI | Read-only permissions, full-SHA action pins, explicit installation of all three OS-less targets before the ordinary repository gate, live release-control verification, Clippy enforcement for both all-feature and no-default-feature configurations, stage-aware acceptance of development milestones without scheduled reports, and fail-closed PASS/PASS or remediation-stage RETEST REQUIRED/PENDING validation whenever a current report exists |
| CodeQL | GitHub Default setup; no advanced workflow |
| Panic posture | Explicit `panic!`, `unwrap()` and `expect()` are forbidden by workspace lint; assertions and bounds checks can still panic. The repository's release evidence profile retains overflow checks and chooses abort; downstream workspace profiles are not inherited from dependencies and applications choose their own strategy. SHA-1 and MD5 private buffer guards are always-on assertions before writes; valid public APIs cannot construct a violating offset. Unwind runs normal owner destruction, abort does not; neither repairs arbitrary memory corruption. See [panic strategy](panic-strategy.md) and the real downstream default/unwind/abort release regression |
