# v0.34.0 — DER ownership and type-coverage foundation (internally tagged)

The first checkpoint records what callers of `brynja-pki` can observe today,
before moving any implementation. No production code, package version, or
dependency changed in this checkpoint.

At baseline commit `33a6af04`, `python3 scripts/pki/check-der-consumer.py`
packaged PKI and core, then built an isolated consumer offline. Cargo metadata
had to resolve both libraries to the unpacked archives. The original 14 framing
and 9 typed-value tests were copied unmodified from the checkout: the PKI
archive does not ship those tests. Two additional consumer tests established:

- The empty-content result for each primitive universal tag number 0–36
  plus 37 as an unassigned example. A framing error, malformed content for a
  known type and a type outside the primitive decoder are distinct outcomes.
- Framing preserves the original borrowed encoding. A well-framed SEQUENCE
  does not validate a child's BOOLEAN value, a context-specific tag does not
  imply a universal type, and SET and SET OF require different schema choices.

All 25 tests passed on Linux x86-64 on Rust 1.90.0 and 1.100.1, and the
`no_std` consumer compiled for Cortex-M on both. This is the **before-move**
baseline, not a result for a new leaf or for other hosted platforms.
Three separate scratch builds of the unpacked PKI library (Rust 1.100.1)
confirmed the new tests fail if unsupported tags become accepted, BOOLEAN
TRUE accepts the noncanonical contents 01, or the encoded-byte accessor
returns only the contents and loses the header.

## Ownership extraction

The workspace now has one dependency-free, allocation-free `no_std` codec
owner: [brynja-encoding-der](../crates/brynja-encoding-der/README.md).
PKI re-exports its exact types. At extraction commit `362db455` the moved implementation files matched their
pre-extraction bytes except for crate names in rustdoc examples. There is
no encoder, new wire rule or certificate validator in this change.

The same package checker now replays all 23 original tests on each import
path. It checks Cargo's resolved graph, rejects any dependencies declared
by the DER leaf, and compiles cross-crate type identity on Cortex-M. These are local
development archives: this internal milestone does not publish either crate
or alter the existing registry PKI package.

A separate follow-up replaced the BMPString and UniversalString readers'
fixed-width slice conversions with typed two- and four-byte chunks. A third
consumer test checks every two-byte code unit, four-byte scalar boundaries,
and incomplete trailing units. The admitted characters and error are unchanged.

The [DER inventory](../assurance/der-foundation/README.md) now records the
universal tags, schema rules, reader limits and future operation owners. The
packaged fixture checks the tag table against the public decoder and includes
negative controls for a missing row and a false support claim.

## Hosted package evidence

The [platform record](../assurance/der-foundation/v0.34.0-platforms.tsv)
binds each executable to its compiler, suite, execution environment and
digest. All 52 cases passed on **both Rust 1.90.0 and 1.100.1** on each of
the five hosted rows: native Linux x86-64, Linux ARM64, Linux RV64, Apple
Silicon, and Windows x64 MSVC in the dedicated host-CPU Brynja guest.
Windows VBS and Memory Integrity were running; the tests were ordinary
processes, not enclave tests. Linux ARM64 and RV64 also passed under
QEMU user-mode with the same ten executable hashes as their native rows.
That is 520 hosted native/host-CPU test executions and 208 supplemental
emulated executions, not 728 distinct cases. Cortex-M remains compile-only.
See the [offline replay instructions](../assurance/der-foundation/README.md#replaying-the-packaged-platform-checks).

## Review disposition

The standards ledger, requirement matrix and lifecycle register now distinguish
X.680 type notation from the X.690 wire rules and their erratum.

The [scoped hostile-codec review](../security/pentest/v0.34.0.md) is in.
The leaf now ships regression tests, executed from its unpacked archive
on both compilers. The scoped retest cleared that change. The container,
text and time limits are now also visible in the API documentation, with a
tested single-document example on the reader. No registry upload is planned.

The first writer belongs to v0.34.1; complete DER acceptance and standalone
BER have separate roadmap entries. A successful framing check is not a claim
that an arbitrary ASN.1 value or signed object is valid.
