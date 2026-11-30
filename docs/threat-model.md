# Brynja Threat Model

Status: initial; expands with every milestone

The unpublished Fp25519 leaf admits public operands only. Its decoder reveals
whether the input is canonical; it is not an X25519 wire decoder or a point
validator. Running every multiplication bit does not establish constant-time
machine code. Dropping an element clears its owned bytes, not caller copies,
registers or spills. Do not use this milestone for private scalars or keys.

The internal integer foundation treats width and shift counts as public.
Keep carry, borrow and comparison results secret unless the caller's policy
permits disclosure. Exact-width import does not validate an RSA modulus.
Fixed loop bounds do not establish constant-time machine code. Clearing the
owner does not erase exported bytes, earlier moves, registers or spills.
The return-by-value importer is for public data. Use in-place import to
avoid requesting another whole-value return, not as a private-key guarantee.

Montgomery residue inputs and modulus are public. Admission may disclose whether
an operand is in range. Encoded values borrow a specific live context;
ordinary integers and encoded values are distinct types. The raw wide
reducer still computes an integer and cannot import an encoded owner.
An odd modulus is not evidence of RSA key validity. Secret CRT parameters
must not be admitted through this public API.

Only the unpublished leaf's default-off secret-exponent operation treats
the exponent and result as secret. Widths and context identity are public.
Clearing the result guard does not clear the borrowed exponent, copies
made by its caller, or digit spills. This is not a blinded RSA operation.

For ChaCha20-Poly1305 the sender assumes an application-reserved range that
does not overlap any use of the same key, including after restart. Reusing
a nonce repeats both the payload stream and the one-time authentication key.
Opening authenticates the bytes supplied; it does not detect replay. Staged
commit and named scratch clearing do not imply protection from physical faults,
abort, dumps, register or compiler spill disclosure.

An opt-in SIMD MAC or AEAD pair does not pin its thread or attest the host.
The advertised instruction set must remain usable wherever that thread runs.
The RV64 Linux MAC checks the calling thread's vector permission; that cannot
protect an independently vectorized application or libc. Short fragmented
updates can be slower than portable. The [native throughput measurements](../release-notes/RELEASE_NOTES_0.31.2.md)
are not timing-leakage or physical-fault qualification.

Poly1305 authenticates one message per independent one-time key. An owner
cannot prevent reuse of copied key bytes or enforce uniqueness after restart.
The caller owns key generation and replay policy. On both reviewed x86-64
builds a move copied accumulator state on the stack; [the clearing guarantee](assurance/poly1305-portable.md)
does not extend to earlier copies, aborts or forgotten owners.

Raw ChaCha20 is malleable: a changed ciphertext bit changes the corresponding
plaintext bit without a failure signal. Reusing a key/nonce range also reuses
keystream. Neither is prevented by the per-owner counter check. Protocols
must supply authentication and unique nonce allocation; see the
[ChaCha20 verification scope](assurance/chacha20-development.md). The explicit
SIMD owners share those limits. Compile for the instruction set usable across
the deployment; these owners do not probe the current CPU or pin a thread.
Clearing owned scratch does not guarantee erasure of spills or SIMD registers.
The v0.30.2 consumer reports the statically selected type and checks the
installed binary for its kernel symbol. Neither check establishes host ISA
stability, constant-time execution or authentication.

The [installed AEAD consumer](../assurance/aead-installed-consumer/README.md)
checks behavior at an application boundary; it does not supply a durable
nonce allocator, anti-replay state, platform qualification or a validated
module. Those deployment assumptions are unchanged in v0.29.4.

## Paired native AES-GCM and GMAC (v0.29.3)

An application choosing the accelerated API must deploy the ISA-specialized build
only where those instructions are usable, and keep the admitted AES and
field-multiply features usable across scheduling and VM migration. The pair does not
pin application threads. Choose a baseline portable build when that platform
contract cannot be met; a check inside an ISA-specialized executable cannot
make the whole executable safe on an incompatible processor.

The [one-host timing observation](assurance/aead-accelerated-development.md#scoped-x86-timing-result)
does not rule out timing leakage on that host or others. Startup self-tests
do not detect arbitrary faults during later computations. The portable
nonce, key separation, replay and resource-limit obligations still apply.

## Portable GMAC (v0.29.1)

GMAC authenticates cleartext; observers can read it, and receivers can accept
the same valid record twice. The protocol must bind its context into the
authenticated bytes and decide whether a record is fresh. Keep GMAC keys
separate from GCM keys: a GCM record with an empty payload uses the same
construction. A distinct Rust tag type prevents accidental API substitution,
not cross-protocol reuse of the same key and bytes. Attackers can submit
large records or many invalid tags; applications must cap both.

## Portable AES-GCM (v0.29.0)

A peer controls the received IV, AAD, ciphertext and tag. Failed verification
must not release plaintext. A valid tag does not establish freshness: a receiver
will accept a replay unless its protocol tracks and rejects it. Reusing a
sending key/IV pair breaks GCM's security even if both calls succeed. A Rust
owner cannot detect a second import after a fork, restart or storage rollback.
Applications must enforce durable reservations and bound untrusted message
sizes and failed verification attempts. The [crate controls](security-controls.md#portable-aes-gcm-development-contract-v0290)
do not promise physical fault resistance or whole-target constant-time behavior.

## Portable GHASH (v0.28.0)

Treat the subkey and raw intermediate as secrets. A caller that publishes
the intermediate as a tag or omits the higher-level construction's framing
does not obtain authentication. Public input controls work up to the caller's
byte budget; choose that budget before accepting untrusted input.
The [development contract](security-controls.md#portable-ghash-development-contract-v0280)
describes cleanup and the limits of the host-specific side-channel evidence.

## RISC-V AES candidate boundary (v0.27.4)

The evidence-only RV64 scalar backend must reject wrong architectures, missing
Zkne/Zknd features, stale/revoked authority and failed startup before releasing
output. Safe callers must not gain overlapping secret storage or retain admitted
secret output after an operation error/unwind. Public output is staged until
successful completion. The [control mapping](security-controls.md#risc-v-aes-candidate-controls-v0274)
and [development record](assurance/aes-riscv-development.md) identify the tests
and bounded final-linked reviews for these threats.

The compiler, QEMU implementation, runtime and external unwinder remain trusted
within their recorded scopes. Emulator success cannot establish that real
hardware has the advertised ISA or data-independent timing. Register/spill
residue, paging/dumps, power/EM observation and computational fault injection
remain deployment limitations; startup corruption checks do not detect later
faults in every operation. The offered host lacks the AES extensions. Ordinary
static and hosted RISC-V AES admission therefore remains closed, without
forcing an HSM on other users or adding a military build profile.

## Assets

Traffic keys, private keys, PSKs, tickets, exporter secrets, transcript state,
trust anchors, peer identity decisions, plaintext, configuration intent, and
availability are protected assets. FIPS assets additionally include exact
module identity, certificate and caveat truth, approved-service results,
self-test and permanent-error state, entropy and operational-environment
identity, security-policy integrity, and the boundary between validated and
ordinary Brynja packages.
Standards assets include exact current and compatibility source identity,
normative requirement strength, registry values, errata decisions, explicit
surface disposition, and source-to-code-and-test traceability.

## Adversaries

Assume an active network attacker controls bytes, segmentation, ordering,
duplication, loss, timing, downgrade signals, certificates, names, extensions,
alerts, retry behavior, and connection volume. Also consider malicious peers,
compromised roots, local unprivileged observers, dependency/supply-chain
attackers, CI compromise, operator mistakes, weak platform entropy/time, and
cross-protocol confusion. Also assume attempts to select the wrong FIPS module
or operational environment, inject a generic provider, suppress service
indicators, reuse a certificate claim for a changed artifact, operate after
sunset or revocation, and confuse a patched unvalidated line with the validated
line. Also assume stale or obsolete RFC text presented as current, silently
weakened SHOULD requirements, unsigned or contradictory-revocation
certificates, suppressed Must-Staple failures, DTLS path hijacking during CID
migration, forged OCSP cache metadata, external-PSK role or peer misbinding,
production secret logging, and HPKE replay, loss, role confusion, or
use-after-failure. Assurance infrastructure additionally assumes hostile
corpora and adapters that hang, crash, flood output, emit malformed or
noncanonical results, disagree silently, attempt shell or capability escape,
or exploit a verifier/toolchain mismatch to create a false proof claim.
Legacy SHA-1/MD5 callers may mistake a complete implementation or hardened memory
for restored collision resistance or implicit protocol admission. The isolated
leaves must not enter modern defaults; future legacy constructions need separate
typed admission. Attackers may supply noncanonical tails, exhaust the bit
counter, reuse finalized state, forge hardened capabilities, induce output
failure, or target private scratch during unwind. Mandatory owned-region
cleanup and closed consuming APIs address those paths, not compiler-created,
register, platform, or caller copies. MD5 length padding must retain the low
64 bits rather than inherit SHA-1's exhaustion rule. See the
[SHA-1 boundary](legacy-sha1.md) and [MD5 boundary](legacy-md5.md).

Foundation-domain attackers additionally try to overflow or underflow numeric
state, force platform-width truncation, confuse item counts with byte lengths,
wrap sequence numbers or epochs, select accidental unlimited defaults, mutate
limit policy during an operation, or extract configured limits through errors.
Cursor attackers additionally supply every possible truncation boundary,
oversized lengths that overflow end offsets, valid prefixes with trailing
bytes, and read sequences intended to advance state after failure, fork parser
state, escape caller lifetimes, or disclose input through diagnostics. Output
attackers additionally force capacity and aggregate-length failures after
valid prefixes, split data across empty and non-empty parts, and attempt to
observe partial mutation, outside-buffer writes, stale cursor advancement,
mutable aliasing, or output-derived diagnostics.
Workspace attackers additionally attempt to confuse named arena domains,
reuse caller storage containing prior connection material, read a retained-byte
allocation before complete initialization, treat `SecretDomain` as a secret
owner or erasure guarantee, store private keys in the certificate arena, or
infer destruction from an ordinary safe fill, debug canary, or drop.
Secret-lifecycle attackers additionally attempt partial-initialization escape,
duplicate completion, missed destruction on error or replacement, early
termination after one failed destruction target, value-bearing diagnostics,
false local-memory erasure assertions, or production reachability of the RFC
9850 traffic-secret key logger.
Owned-memory attackers additionally try to elide clearing stores through
optimization, escape the one core-memory unsafe block or any separately
inventoried CPU-kernel boundary, read partial initialization,
retain prior caller bytes, overrun a region, create mutable aliases, confuse a
returned local-memory completion with cache or DMA completion, or extend the
claim to registers, copies, dumps, suspend images, physical memory, forgotten
owners, concurrency, and termination.
Constant-time attackers additionally attempt to forge noncanonical decisions
or masks, trigger secret-dependent branches or early exits, exploit dynamic
lengths, observe accidental declassification, or rely on compiler lowering that
reintroduces variable work on a supported toolchain or target.
Provider-boundary attackers additionally attempt to broaden one direction into
its opposite, forge or duplicate provider authority, swap providers after
policy selection, trigger an implicit fallback, exceed caller limits before an
effect, smuggle protocol-version or platform policy into a generic request,
obtain mutable output before commitment, omit a secret-copy destruction duty,
or treat request preparation as provider completion.
CPU-backend attackers additionally attempt to replay KAT or approval evidence
between equal profiles backed by different measured artifacts or operational
environments, substitute an equal-generation session, migrate one Rust thread
to a logical CPU or hart lacking the admitted instructions, exploit stale
hot-plug or migration state, invalidate logical authority reentrantly during a
platform callback, delay or yield between feature validation and instruction
use, inject an application closure into direct entry, or omit x86 OSXSAVE/XCR0
and RISC-V extension dependencies from the usable-feature predicate.
Supply-chain attackers additionally try to replace a planned first-party Rust
primitive or FIPS service with a C/native wrapper, vendor object, build-script
download, system cryptographic provider, rustls built-in provider, misleading
pure-Rust facade, or optional adapter dependency that enters a core graph.

## Required Controls

### AES-128 block boundary (v0.27.0 development)

Assets are imported key bytes, the ephemeral expansion schedule, plaintext,
secret-classified ciphertext, intermediate state and caller-owned destinations.
Attackers may control all block contents, repeatedly query a reused key, observe
timing/cache behavior, supply the wrong key width, misuse overlapping storage,
retain secret output after key destruction, induce error/unwind, or mistake raw
block encryption for an authenticated message construction. They may also
confuse AES-128 progress with completion of AES-192/256, CPU admission or FIPS
validation.

The [AES control mapping](security-controls.md#aes-128-development-contract-v0270)
binds fixed array sizes, distinct forward/inverse operations, affine clearing
owners, explicit ciphertext release and operation-local scratch to their actual
checks. Secret destinations clear on admitted failures; public ciphertext
destinations are unchanged on failures. Safe borrows prevent overlapping input
and output and prevent callers from mutating live key/output storage. Ordinary
Drop and explicit consuming clear delegate to core; caller-created copies do
not inherit those owners. Round-boundary fault hooks test error/unwind behavior,
not arbitrary instruction faults, hardware fault attacks or a malicious core
clearing implementation.

There is no entropy source or key-generation claim, no mode/nonce/padding/MAC,
no replay handling, no backend dispatch and no cancellation/rekey API. A caller
chooses secure key material and a reviewed higher-level construction. A
successful block decrypt is not authentication. Explicit public ciphertext
authority is an API acknowledgement, not enforcement against a caller that
deliberately copies bytes obtained through secret exposure.

Table-free fixed-work source and passing vectors do not establish compiled
constant time. Local adversaries, optimizer changes and final-link transforms
remain relevant. Cleanup of guarded storage does not imply register/spill,
caller-copy, cache, swap, crash-dump or physical-memory erasure, and does not
survive forgotten owners or abort. The development-owner record must preserve
these limits and must not promote the planned family to a qualified capability.

### AES-192/256 block boundary (v0.27.1 development)

The wide-key slices add 24/32-byte keys and 208/240-byte expanded schedules to
the AES asset inventory. An attacker can exploit width/round confusion, the
AES-256-specific extra SubWord step, stale cached-key storage, accidental secret
publication, repeated chosen blocks or implementation-dependent control/address
leakage. Named types and exact caller buffers prevent implicit selection and
cross-width reinterpretation. Only 12/14-round private parameter triples are
instantiated. The shared field primitive is reused, but each expansion and
transform instantiation has its own vectors, fault checks and emitted review.

The [wide control mapping](security-controls.md#aes-192256-development-contract-v0271)
distinguishes runtime, API, bounded proof, compiler and timing observations.
Cached schedules trade repeated expansion for longer-lived key-equivalent
material. They remain affine, caller-owned, non-exportable through the API and
thread-local, and are cleared on explicit clear/Drop. That does not erase caller
input copies, registers, spills, swap or dumps. Secret-output guards are separate
from key lifetimes. Public ciphertext requires acknowledgement and is staged
until success; there is no public plaintext release API.

One host's zero/FF timing contrasts cannot exclude other inputs, cache attacks,
compiler transformations, speculative effects, power/EM leakage or faults.
The cached-operation screen excludes import/Drop, which is measured separately.
Injected Rust errors/unwinds test cleanup/transactional behavior, not physical
fault detection. No HSM is required or claimed supported by these new software
owners. Provider integration remains a separate AES-128 contract. Modes,
authentication, key generation, backend admission and protocol policy remain
outside this block API. Broader qualification remains explicitly scheduled,
not inferred from passing local checks.

### HKDF composition boundary (v0.26.0 development)

HKDF assets are IKM, imported/extracted PRKs, intermediate HMAC outputs and
derived keys. Adversarial callers can choose input lengths, salt/info, label
bytes, contexts and destination sizes; mistakes can confuse algorithm identity,
raw IKM with an imported PRK, roles or protocols, or modern and legacy selection.
Length overflow/counter wrap, partial output after failure, overlapping borrows,
reused stale destination bytes and recoverable interruption are explicit threats.

The [HKDF control contract](security-controls.md#hkdf-development-contract-v0260)
maps these threats to sealed identities, checked admission, caller-backed
clearing owners, safe borrow exclusion and scoped vector/fault/bounds tests.
SHA-1 compatibility is a separately selected crate requiring acknowledgement;
it is not a downgrade path inside the modern API. Its implementation does not
authorize use in a new protocol or restore SHA-1 collision resistance.

The construction does not supply entropy, enforce domain separation, authenticate
inputs or implement a TLS schedule. Weak imported PRKs and repeated identical
PRK/info requests cannot be detected as misuse. Large borrowed salt, IKM, PRK or
info buffers can consume proportionate CPU; callers own request/work limits.
Lengths, algorithm choice and public errors are observable. HMAC dependencies
and compiler lowering remain part of the side-channel boundary; source review
and bounded public-predicate proofs are not constant-time certification.

Drop-based observations exclude caller copies, forgotten owners, aborts and
termination, spills/registers, dumps/paging and physical attacks. Fault injection
occurs at HKDF composition checkpoints, not arbitrary instructions or failures
inside HMAC. No protected memory, native execution, independent review or FIPS
claim follows from the local tracker being green.

### Foundation and existing component controls

- strict canonical parsing with exact consumption and bounded work;
- fallible untrusted-input paths return typed errors and must not rely on
  unwinding, panic recovery, unchecked arithmetic, or indexing; release builds
  deliberately abort if an otherwise unreachable panic violates this boundary,
  accepting availability loss as the final fail-closed response;
- typed states that cannot emit application data before authentication;
- transcript and negotiation binding with downgrade and cross-protocol checks;
- constant-time secret operations and explicit secret lifetime/erasure;
- normalized private decision and mask representations, one explicitly named
  public declassification, fixed-width unsigned-word and compile-time-array
  equality/selection/swap, exhaustive functional tests, hash-locked source
  policy, mask optimization barriers, and optimized LLVM plus target-specific
  function-body assembly witnesses across every supported stable compiler and
  promised target; non-array conditional branches, non-public array branches,
  RV32 numeric argument-register aliases and all eighteen conditional forms are
  classified, and direct Choice-register branches or memory addresses fail closed; these are
  bounded implementation controls, not
  formal proof, statistical timing evidence, arbitrary-composition coverage, or
  a microarchitectural guarantee;
- immutable single-assignment provider capability snapshots with nineteen
  direction-specific operations, including separate MAC generation and
  verification, transactional named installation, frozen
  caller resource/work limits, mandatory nonempty destruction duties, opaque
  nonduplicable handles, exact-operation authorization, immutable
  version-neutral request metadata, exact installed-provider retention,
  pre-effect length checks, verification-output prohibition, and monotonic
  provider-owned work charging; request holders cannot manufacture results,
  the chosen provider never changes or falls back, and this authority layer
  makes no provider-effect, algorithm, completion, platform, pending-lifecycle,
  or FIPS claim;
- opaque measured backend-instance identity and exact-session-borrowing KAT
  pass/failure evidence; accelerated entry additionally requires an opaque
  platform-issued lease bound to the exact session/runtime, a sealed context
  that acquires a migration-excluding guard while checking CPU or hart identity,
  migration generation, the complete usable feature predicate, and required OS
  or architectural state, a second logical-authority validation after every
  platform callback, and direct sealed-kernel execution while the guard remains
  live; no application closure or public identity, evidence, lease, context,
  guard, or kernel constructor and no executable backend implementation exists
  at v0.13.1;
- nonce uniqueness, sequence exhaustion, replay, key-update, and ticket limits;
- private-field bounded numeric values, checked arithmetic in every profile,
  semantically separate quantities, non-wrapping monotonic values, explicit
  immutable single-assignment budgets with typed duplicate and incomplete
  construction failures, and limit-value-free exhaustion errors;
- private-field borrowed cursors with checked end offsets, bounds-checked slice
  access, exact success-only advancement, unchanged state on every failure,
  explicit trailing-data rejection, caller-bound input lifetimes, no cursor
  cloning or formatting, and value-free read errors;
- private-field caller-buffer write cursors with exclusive output lifetimes,
  checked complete-range and aggregate-part preflight, exact success-only
  mutation and advancement, byte-for-byte failure preservation, consuming
  exact-capacity completion, no cursor cloning or formatting, and value-free
  write errors;
- exact caller-workspace partitioning with compile-time domain separation,
  complete-range allocation, retained-byte initialization duties, and an
  explicit prohibition on secret-bearing consumption until typed complete
  initialization and proven complete-region destruction are implemented;
- affine secret initialization with exact complete-write transition,
  single-consumption destruction completion, all-target cleanup attempts,
  returned terminal failure on explicit transitions, mandatory durable or
  fail-stop notification for a failure reached through `Drop`; the abstract
  state remains byte-free while only the v0.11 owned-region state may back it;
- exclusive borrowed secret-region ownership that clears prior bytes before
  write-only sequential initialization, exposes read access only after exact
  completion, clears the complete region on explicit and Drop exits, confines
  one volatile store to one private unsafe module, verifies emitted code at MIR,
  LLVM IR, and assembly levels, and keeps cache, DMA, copy, dump, physical, and
  termination duties outside the local-allocation completion claim;
- RFC 9850 traffic-secret logging only in a separately compiled, unpublished
  test-support package that production packages and features cannot reach;
- fail-closed entropy, time, identity, revocation, and algorithm policy;
- no secret-bearing logs, panics, debug formatting, or error strings;
- modern/legacy package and runtime isolation;
- deterministic builds, pinned CI actions, no unreviewed external dependency
  in any core graph, one exact allocation-free Base64-ng encoding boundary,
  isolated exact dependency closures for separately selected ecosystem
  adapters, SBOMs, and a current committed pentest report that must
  change with every later release candidate fix;
- a permanent machine-enforced first-party Rust cryptography rule rejecting
  foreign cryptographic source, objects, libraries, build scripts, native-link
  metadata, foreign ABIs, delegated software providers, and FIPS wrappers,
  while allowing only separately gated first-party Rust intrinsics or inline
  assembly as exact Brynja CPU implementation symbols;
- explicit package classes and exact no-default and all-feature graph policy so
  optional features cannot smuggle legacy, research, tooling, or platform code
  across a product boundary;
- protected signed linear history, accountable bypass identities, clean
  CodeQL, exact signed release tags, and regular committed report files;
- exact-pinned, default-features-disabled admission of any optional
  `brynja-sanitization` adapter, with no `zeroize` or third-party crate in its
  activated graph and no path into facades, engines, or the FIPS module;
- machine-readable protocol-surface classification so new or changed standards
  and IANA entries cannot remain silently unowned;
- current RFC update closure, globally reconciled normative-section decisions,
  verified cross-bundle delegation, and complete requirement traceability,
  with cross-policy conflicts, RFC 6066 semantic misbinding,
  obsolete-authority, orphan, drift, and weakened-language failures;
- current PKIX revocation and policy semantics, authoritative Must-Staple
  failure, signed OCSP authority over caller-owned cache metadata, pairwise and
  domain-bound external PSKs, production key-log isolation, DTLS-owned
  path-bound return-routability state, extension, ContentType 27 and message
  registries, bounded RFC 6066 peer ClientHello ignore with separate
  configuration rejection and TLS 1.2 ownership,
  source-blocked legacy lifecycles, and terminal HPKE context invalidation and
  destruction;
- deterministic bounded mutation and external-process differential execution
  with no shell, descriptor-bound limit-plus-one input reads, one-case corpus
  streaming, Windows kill-on-close Job Objects, cooperative POSIX
  process-group cleanup, fail-closed hostile-POSIX external-containment
  preconditions, simultaneous output caps, canonical result parsing, explicit
  replay identity, at least two distinct adapters, exact external tool pins,
  separate release/Kani compiler pairings, and caller-enforced OS sandboxing;
- certificate-bound FIPS module selection, mandatory service indicators,
  approved-only typestates, exact operational-environment matching, immutable
  validated artifacts, and fail-closed claim withdrawal or revalidation after
  guidance, algorithm, vulnerability, patch, certificate, or environment drift.

## Non-Goals At 0.13.1

No transport security or interoperability guarantee exists. The only protocol
code consists of allocation-free shared alert/failure, bounded
numeric/resource value domains, and protocol-neutral borrowed read and
transactional caller-buffer write cursors, an exact caller-owned workspace
partition with monotonic arena accounting, an abstract secret-lifetime
contract, and exclusive caller-owned secret-region clearing. There is no cache,
DMA, register, copy, dump, suspend-image, physical-memory, forgotten-owner, or
termination erasure guarantee, integer encoder or decoder, framing layer,
protocol parser, record layer, arena release or reuse, handshake, provider
implementation or effect, algorithm/key identifier, entropy source, path
engine, storage backend, PKI, or
cryptography. v0.13 provider types authorize only bounded metadata for one
explicitly chosen provider; they retain that exact provider but do not perform
or complete the operation. A later trusted provider effect must derive and
charge actual work before each expensive step and return its authoritative
result directly; application code cannot supply a work estimate or construct a
result receipt. v0.15 clock contracts classify time without reading a platform clock.
v0.16 pending types bind the exact authorizing provider, charge its derived
nonzero cost before issuing a non-forgeable work permit, and retain borrowed
continuation state across recoverable activation, resume, cancellation, and
terminal-cleanup unwinding
without implementing a provider effect; application code cannot forge a work
permit or authoritative completion from an informational event.
v0.17 FIPS-aware types classify one installed provider's complete broad
operation surface explicitly non-approved and bind exact build,
operational-environment, backend-feature, provider-derived SSP destruction,
self-test and permanent-failure assumptions without implementing a service.
Nonempty approved sets fail until exact service identities exist, and an
operation-only indicator cannot authorize execution.
Permanent failure is currently scoped to a caller-owned session. Because no
service is approved or executable, constructing a sibling session is not a
present bypass. v0.175.0 must introduce one module-wide irreversible latch
shared by current and future sessions before any executable or approved FIPS
service exists.
Ordinary backend policy, opportunistic/std dispatch, and the sealed-provider
placeholder cannot cross that boundary. The self-test runner is explicitly
trusted; dishonest runner success remains an operating-boundary violation, not
evidence created or detected by these policy types.
Its application-implementable return value grants no execution or approved
status. v0.173.0 must make both require an opaque unforgeable module-owned
attestation, and v0.175.1 must ensure only complete final-image integrity and
pre-operational tests can issue an artifact-, environment-, generation-, and
test-plan-bound instance.
v0.13.1 backend types add only inert identities, exact feature/operation
profiles, policy selection, caller-owned KAT health state, generation
invalidation, permanent quarantine, opaque measured-instance binding,
exact-session KAT evidence, opaque CPU leases, immediate CPU-context
guard acquisition, migration exclusion held across a direct sealed-kernel call,
post-callback logical revalidation, and thread-bound authority. They do not
provide an instance, lease, context, guard, or kernel constructor, accept an
application callback, detect a CPU, call an intrinsic, execute assembly or an
accelerated kernel implementation, initialize a global cache, measure
performance or timing, approve a module, complete a provider effect, or
establish FIPS validation.
v0.13.2 adds two inert, unpublished package boundaries and a hash-bound future
admission register. Both packages remain outside the ordinary facade and
protocol engines. The register admits zero kernels and zero new low-level-code
allowances; a reserved path, identity, feature bundle, or ABI precondition is
not execution authority or implementation evidence.
v0.13.3 adds only the machine-readable native-evidence and performance-
admission route. It rejects stale, fabricated-native, mixed-CPU, non-finite,
noisy, order-biased, incomplete, unhashed, or emulation-promoted evidence and
keeps every unavailable or unmeasured backend unadmitted without blocking
portable scalar builds. Machine-readable artifacts must match the source,
measured binary, complete run context, and declared results, and observed
operating state must exactly match the reviewed backend ABI prerequisites.
Because runner metadata and hashes do not authenticate execution, every
candidate/native claim is forbidden until a reviewed trusted-runner trust root
and signature verifier are separately admitted. Its mock state fixture and
registered hardware lanes are not cryptographic implementations, benchmarks,
side-channel results, support claims, or FIPS approval.

v0.14.0 adds affine raw-entropy input and initialized secure-random state
contracts. They defend against purpose/strength/length confusion, output
underfill, partial-output exposure, stale or inherited post-fork state,
unbounded use between reseeds, rollback, retry/permanent fault confusion, and
silent continued use after terminal failure. They do not estimate entropy,
implement a DRBG or source, access an OS RNG, provide FFI, or grant FIPS or
independent-verification status. The deterministic engine is a predictable
repository-only test fixture and machine policy forbids production reachability.
Failed explicit teardown, `Drop`, rejected initialization, and terminal
quarantine now share one mandatory destruction-failure handler after the v0.14
assessment identified the explicit-path omission; repository-owner retest
passed with zero open findings.
v0.15.0 separates externally adjustable signed Unix wall time from opaque
generation-bound monotonic time. Canonical checked arithmetic rejects malformed
subseconds, overflow, underflow, reversed ranges, wrong direction, generation
reuse, purpose confusion, deadline overflow, and raw-source rollback. Temporary
unavailability returns no substitute value and preserves prior monotonic state;
rollback permanently fails the wrapper. This does not authenticate the
downstream source, prevent wall-clock adjustment, read an OS clock, validate a
certificate, run a protocol timer, store replay state, or create FIPS evidence.
v0.16.0 treats pending continuation state, external signing-key work, and
accelerator handles as affine resources. Exact request-kind and opaque-provider
identity admission prevents certificate, signature, accelerator, and provider
confusion; missing poll, cancel, external-store, or accelerator duties fail
before state exists. Checked effect and backpressure limits bound retry.
Bounded effect-free cost derivation precedes authoritative charging and a
single-use work permit. Effect-free preparation creates inert local state;
after the lifecycle owns it, identity is rechecked immediately before borrowed
activation may create external resources. Activation, resume, cancellation, and destruction borrow state
owned by the lifecycle, so recoverable callback unwinding reaches `Drop` with
partial state intact. Completion, cancellation, provider failure, exhaustion, and
`Drop` require non-cloneable destruction authority. An informational event
cannot complete cleanup or make work authoritative. The downstream
provider remains trusted to destroy its opaque state and every declared
external-store, accelerator, cache, and DMA copy before consuming the token;
forgotten owners, process abort, device failure, dumps, physical remanence, and
dishonest implementations remain outside the upstream type-level claim.
Public profiles, features, approval values, snapshots, and reports are
observational and cannot construct feature evidence, KAT evidence, active
authority, dispatch authority, instance identity, CPU lease, trusted CPU
context, migration-excluding guard, or sealed kernel.
v0.3.0 inventories and locks source
authority, lifecycle, errata, registry, and roadmap ownership. v0.3.1
classifies every pinned registry entry and explicit semantic surface. v0.3.2
proves stable requirement identity, lifecycle, mapping, and drift enforcement
with a 12-requirement authority pilot. v0.3.3 adds 35 cryptography, encoding,
PKIX, OCSP, and CT requirements. v0.3.4 adds 71 TLS, DTLS, and QUIC-TLS
requirements with exact version, state, rejection, and caller-owned
boundaries. v0.3.5 adds 51 optional, HPKE, ECH, ML-KEM, entropy, operational,
legacy, and residual requirements and closes every locked source, roadmap row,
and protocol surface. v0.4.0 adds assurance policy, runners, and OS-less compile
evidence but no protocol corpus, differential backend, Kani proof harness, or
assurance campaign result. v0.5.0 classifies the alert registry, admits
assigned alerts by protocol version, and separates close, cancellation,
local, provider, and resource-exhaustion outcomes without wire or state-machine
behavior. v0.6.0 adds checked bounded arithmetic, distinct counts and lengths,
non-wrapping protocol-neutral sequence/epoch values, and immutable explicit
resource/work limits without claiming direction-specific state or wire
semantics. v0.7.0 adds exact transactional borrowed input consumption without
claiming framing, parsing, secret ownership, or protocol behavior. v0.8.0 adds
complete-operation-preflight caller-buffer writes without claiming integer
encoding, compound rollback across separate successful calls, arenas, overlap
policy, secret destruction, framing, or protocol behavior. v0.9.0 safely
partitions one exact caller buffer into five named disjoint domains and adds
monotonic allocation telemetry without claiming release, reuse, zeroization,
secret ownership, framing, or protocol behavior. v0.10.0 adds only abstract
complete-initialization and destruction-duty states plus repository-only RFC
9850 test support. v0.11.0 adds only the complete exclusively borrowed Rust
allocation clearing primitive and affine byte-backed region states; it makes no
platform-wide erasure, protocol, interoperability, independent-review, FIPS, or
production claim. v0.12.0 adds only fixed-width constant-time operations and
bounded compiler evidence. v0.13.0 adds only provider capabilities, opaque
authority tokens, and bounded immutable request metadata. v0.13.1 adds only
CPU-backend capability, health, policy, and dispatch contracts without any
backend implementation or detection. v0.13.2 adds only inert CPU package and
future-admission boundaries without a primitive, detector, kernel, performance
claim, independent verification, or FIPS approval. v0.13.3 adds only evidence
schema, harness, lane, and zero-admission contracts; it records no native
result and admits no backend.
v0.14.0 adds only entropy and initialized secure-random state contracts plus
production-unreachable deterministic test support; it adds no randomness
algorithm, source, platform effect, source-health evidence, or validation.
v0.15.0 adds only typed time values, source interfaces, monotonic rollback
detection, and deterministic test support; it adds no OS clock or protocol,
PKI, ticket, replay, cryptographic, independent-review, or FIPS result.
v0.16.0 adds only bounded affine pending request, effect-state, cancellation,
backpressure, and authoritative destruction transitions; it adds no provider,
certificate validation, signature, external key store, accelerator driver,
algorithm, protocol, platform, independent-review, or FIPS result.
v0.17.0 adds only inert FIPS-aware classification, deterministic-build and
operational-environment expectations, SSP policy, self-test state, permanent
failure and generation-bound service indicators; it adds no cryptographic
module, algorithm, provider effect, self-test implementation, CPU kernel,
measured environment, reproduced binary, SSP effect, CMVP submission,
certificate, independent review, or FIPS validation result.
v0.18.0 adds only sealed security-decision domains, caller-owned authoritative
state, exhaustive typed results, exact rejection/failure reason binding, and
token-gated external-key destruction completion. Informational snapshots
cannot change state; public resolutions cannot forge positive authority;
future accepted or approved paths require sealed exact-subject evidence;
resolved non-terminal outcomes cannot unlock the authority until explicit
affine commitment; each disposition has an opaque non-interchangeable type,
rejection/failure reasons are read-only, and commit must match the exact
disposition retained in authority state; dropping pending work or an uncommitted outcome is terminal;
mandatory self-test failure permanently latches integrity failure; terminal
transitions cannot report ordinary success; and external-key completion cannot
exist without consuming its exact authority- and generation-bound token. The
contract implements no decision policy,
authentication, protocol/profile selection, ticket, resumption, PSK,
early-data, replay, amplification, ECH, provider effect, external key store,
event schema, cryptography, protocol engine, independent review, or FIPS
validation result.
v0.18.1 treats audit observation as adversarially absent, delayed, duplicated,
full, and untimestamped. Events can only duplicate exact opaque authority
values or non-ready snapshots and carry no generation or application-supplied
payload that could become a secret leak or stable identifier. Terminal events
do not fabricate unavailable decision identity. Caller timestamps are explicit
metadata and cannot be replaced by the schema. The fixed FIFO never invokes a
consumer and cannot retry, wait, authorize, commit, complete, latch, alert,
call a provider, or mutate protocol/cryptographic state. Full and zero-capacity
queues drop immediately; exact-until-saturated loss remains visible, while the
mandatory result remains independently authoritative. Caller mishandling of
drained events, timestamp privacy, audit persistence, transport, access
control, serialization, and log retention remain outside the trust boundary.
v0.19.0 treats every TLS and DTLS record byte, declared length, content type,
legacy version, epoch, sequence number, CID, and trailing byte as hostile.
Record parsing receives an already selected typed protocol profile, so wire
bytes cannot choose a version, trigger fallback, or cross an engine boundary.
Parsers borrow immutable input and validate complete headers and bounded
fragments before exposure. Encoders preflight exact caller-owned output and
preserve it on failure. TLS 1.3 and DTLS 1.3 legacy-version exceptions are
explicit, ciphertext constants are exact, and RFC 6520 Heartbeat content and
negotiation are rejected across all modern profiles. TLS 1.3 application data
is categorically rejected from unprotected wire records during both parsing
and construction; its separate post-decryption inner-content classification
remains available. The framing layer does
not decrypt, authenticate, reconstruct truncated DTLS sequence numbers,
enforce anti-replay, interpret handshake messages, perform I/O, or decide
alerts; those later authorities must not infer trust from framing success.
v0.20.0 treats every DER identifier, length, nesting transition, declared
content extent, sibling count, and trailing root as hostile. The reader accepts
only definite minimal framing, uses checked offsets, rejects non-canonical
high tags and universal end-of-contents, prevents a child from escaping its
parent, rejects the semantic parent boundary before every identifier or length
byte access, and exposes only borrowed slices after all framing checks pass.
This pre-access rule closes the Low adjacent-byte error oracle found by the
scheduled v0.20.0 assessment; repository-owner retest of the exact signed
remediation candidate passed with zero open findings. Input,
depth, node, child, identifier-octet, length-octet, value-size, total-work, and
fixed-stack ceilings are immutable. Parsing is non-recursive and a failed call
does not advance observable reader state. A successfully framed element is not
proof of ASN.1 type canonicality, SET ordering, X.509 validity, signature
authenticity, trust, cryptographic safety, independent verification, or FIPS
validation; those decisions remain owned by later milestones.
v0.21.0 additionally treats every ASN.1 value octet, integer sign extension,
bit-padding bit, OID continuation group, character code unit, calendar field,
fraction digit, child encoding, and ordering comparison as hostile. Value
objects borrow already-bounded DER content and admit only exact canonical
encodings. Integer and OID arithmetic is checked, Unicode scalar and admitted
repertoire validation is explicit, UTC/GeneralizedTime validates real dates,
and SET/SET OF ordering is determined from the encoded direct components under
the caller's immutable DER ceilings. Private construction and payload-free
errors prevent unchecked values or attacker-controlled diagnostics from
crossing the boundary. Successful value validation is not schema validation,
DEFAULT omission, AlgorithmIdentifier interpretation, X.509 validity,
signature authenticity, cryptographic safety, independent verification, or
FIPS validation. Escape-bearing ISO 2022 types remain unsupported rather than
being partially accepted.
v0.23.0 treats every SHA-224 message byte, partition, block boundary, padding
position, and accumulated byte count as untrusted. Length admission is checked
before observable state mutation, buffering is fixed-size and allocation-free,
finalization consumes the state, and the distinct FIPS 180-4 IV and 28-byte
output prevent SHA-224 from being represented as truncated SHA-256. NIST short,
long, million-byte, and Monte Carlo results plus every critical padding and
streaming split are executable gates. The ordinary unkeyed state deliberately
makes no secret-remnant, CPU-register, cache, dump, independent-review, or FIPS
140-3 validation claim. Before HMAC or any secret-bearing construction consumes
this path, that owner must provide hardened internal-state cleanup and emitted-
code evidence; callers cannot erase private state hidden inside the hash.
v0.23.1 applies the same hostile-input model to SHA-384 and SHA-512 while
separating their public identities from one private shared 64-bit compression
and buffering owner. Exact distinct IVs prevent algorithm substitution;
128-byte blocks, the 111/112-byte padding boundary, and the 128-bit big-endian
length field are fixed and checked before state mutation. Official vectors,
Monte Carlo chains, independently generated boundary digests, exhaustive
two-part partitions, fixed chunk widths, proof bounds, Miri, and sanitizer
execution guard wrong rounds, padding, truncation, exhaustion, and memory
safety. SHA-384 is not represented as truncated SHA-512. Both APIs remain
ordinary unkeyed hashes with no internal-state erasure, authentication,
independent-review, accelerated-execution, or FIPS-validation claim.
v0.23.2 extends that hostile-input boundary to SHA-512/224 and SHA-512/256 as
separate named algorithms. A private SHA-512/t derivation fixes the mandated
`a5a5a5a5a5a5a5a5` XOR mask and exact eleven-byte ASCII identities, and
executable checks bind its outputs to the normative IV constants used by both
public constructors. Distinct state, digest, and error types plus negative
ordinary-SHA-512 truncation tests prevent accidental algorithm substitution.
The shared buffer retains transactional length, padding, allocation, and
consuming-finalization properties. Both remain ordinary unkeyed hashes with no
secret-state erasure, complete-family acceleration, independent-review, or
FIPS-validation claim.
v0.23.3 treats CPU feature observations, target features, backend identity,
startup answers, and execution reports as untrusted until an exact static or
reviewed detector proof and direct KAT establish one caller-owned session.
SHA-224 reuses only the reviewed SHA-256 compression interface; its IV and
output remain separate. AArch64 SHA-512 and RV64 Zknh SHA-512 candidates reuse
only the private 64-bit schedule and accept exact 128-byte blocks. Forced
QEMU differential tests cover all four SHA-512-family identities, critical
padding boundaries and irregular chunking, while emitted-code checks require
the intended instructions. Exact-commit native correctness and emitted-code
observations also pass on M2 and AWS Arm; AMD and observed-feature AWS Intel
pass the SHA-256-family routes. x86_64 SHA-512 remains scalar-only rather than
treating AVX2 or AVX-512 presence as evidence. The original high-level/detection
routes remain unadmitted. The v0.24.31 static authority separately allows
ordinary raw execution under its complete executable/platform contract;
an emulator result, measurement on another CPU or healthy KAT alone is not
that contract. Native
performance, CPU migration, side-channel, register/spill erasure, independent
review, and FIPS validation remain explicit residuals.

The default-off `static-execution` feature exposes six ordinary raw kernels:
x86 SHA-256, x86 SHA-512, x86 AVX2 Keccak, Arm SHA-256, Arm SHA-512 and Arm SHA3 Keccak.
`static_execution::Authority` requires the complete compiler feature bundle,
the specialized executable platform contract and a direct kernel KAT.
Default hash constructors remain portable. The new surface is not high-level
hash dispatch, hosted runtime detection, hardened processing or a grant for
legacy/RISC-V execution. Every eligible CPU and the OS vector state must stay
compatible throughout execution; a Cargo feature or non-Send owner does not
enforce that deployment. See [static CPU execution](static-cpu-execution.md).
v0.23.4 treats public usability and package completeness as hostile boundaries.
One standalone `no_std` consumer can reach all six algorithms only through
documented leaf and facade APIs, compares independent expectations over varied
real inputs, and repeats the run from an exact isolated offline package
closure. Corrupted expectations, identity or width drift, omitted exports or
documentation, incomplete backend accounting, evidence-feature activation,
and missing archive source must fail. This acceptance cannot authorize a CPU
backend or establish secret-state erasure, independent review, or FIPS
validation.
v0.24.0 treats every SHA3-224/SHA3-256 byte, partition, rate boundary,
counter transition, suffix, padding bit, permutation round and output identity
as hostile to correctness. One private safe-Rust Keccak-f[1600] owner is
unreachable as a raw public primitive; fixed-size arrays, checked `u128`
lengths, transactional updates, consuming finalization, official examples,
exact padding boundaries, exhaustive bounded partitions, raw-Keccak negative
tests, Kani bounds, and a 328-message independent-library differential corpus
constrain the portable surface. The algorithms are unkeyed: their ordinary
states do not promise erasure of buffers, lanes, schedules, stack copies,
registers, or spills. SHA3-384, SHA3-512, SHAKE, acceleration, complete-family
acceptance, independent review, and FIPS validation remain outside this claim.
v0.24.1 extends that same hostile-input and domain-separation model to
SHA3-384 and SHA3-512. Their distinct 104-byte and 72-byte rates, 48-byte and
64-byte outputs, official examples, every adjacent padding boundary, bounded
stream partitions and raw-Keccak negative identities are checked separately;
the four-algorithm differential corpus prevents a shared permutation mistake
from being hidden by one output identity. The milestone adds no SHAKE state,
raw permutation access, acceleration, secret cleanup or validation claim.
v0.24.2 extends the boundary to SHAKE128 and SHAKE256. Absorbing states are
consumed into separate non-cloneable output readers, so squeezing before
finalization or absorbing after output begins is unrepresentable. Exact
168-byte and 136-byte rates and the `0x1f` suffix remain distinct from fixed-
output SHA-3; input and output counters reject overflow before mutation, and
zero-length or repeated caller-owned output cannot expose the raw permutation.
Caller-selected output length still controls linear public work and must be
bounded by the calling protocol. Ordinary XOF state makes no secret-erasure,
independent-review, acceleration, or FIPS-validation claim.
v0.24.3 freezes the portable consumer boundary before acceleration. The
standalone `no_std` fixture reaches all six identities only through shipped
leaf and facade APIs, checks official and independent real-data expectations,
irregular absorption, multi-squeeze output, exact rates, zero output, checked
failure and domain separation, and reruns offline from safely extracted exact
package archives. Hidden features, invalid phase use, private permutation
access and incomplete package contents fail. This proves portable public
usability, not accelerated equivalence, secret erasure, independent review, or
FIPS validation.
v0.24.4 treats ISA feature claims, compiler lowering, candidate selection,
startup answers, lane contents, and cross-backend equivalence as hostile. The
x86_64 AVX2 and AArch64 SHA3 kernels are isolated, hash-bound, fixed-round,
and reachable only through a thread-bound evidence session after an exact
architecture/feature proof and direct KAT. A bad KAT permanently quarantines
that session. Independent 1,024-state permutation and all-six-identity
fixed/XOF differentials prevent one shared candidate error from hiding behind
a single digest; endpoint assembly checks and supplemental QEMU prove intended
instruction lowering and execution. Neither compilation, emulation, a passing
KAT, nor unauthenticated native output authorizes public dispatch. RISC-V stays
scalar-only because pinned ratified authorities contain no qualifying Keccak
operation. Native provenance, CPU migration, performance, side-channel,
register/spill/secret-state erasure, independent review, and FIPS validation
remain explicit residuals.
Planned,
future-work, blocked, legacy,
governance-tool, and policy-only assurance states are not protocol
implementation, formal verification, bare-metal runtime support, or FIPS
validation claims.
