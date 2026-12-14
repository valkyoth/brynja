# v0.35.3 — Explicit HKDF-SHA3 and the X.690 publication checkpoint

Candidate for the first crates.io publication since [v0.30.6](RELEASE_NOTES_0.30.6.md).
This document is not a review disposition, a signed tag or an upload receipt.

## Choosing an HKDF hash

For a new design specifying SHA3-256, use `Prk::<Sha3_256>::extract`
from `brynja::crypto::hkdf` or `brynja_crypto::hkdf`. The
[example](../crates/brynja-crypto/README.md) shows caller-owned buffers.
SHA3-224, SHA3-384 and SHA3-512 use the same Extract, Expand and
multipart Expand API. There is no implicit default or new dependency.

- Existing SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256
  calls keep their outputs. Use the hash specified by the protocol or stored
  format. SHAKE and arbitrary SHA-512/t are not HKDF choices.
- The two TLS label helpers remain SHA-2 only. Generic wrappers calling
  `expand_label` or `expand_tls13` must now bound their algorithm with
  `hkdf::TlsLabelAlgorithm` instead of just `hkdf::Algorithm`. No TLS or
  HPKE suite is added. Concrete SHA-2 callers need no change. The sealed
  trait permits framing, not suite selection: enforce the negotiated hash.
- For SHA3-512, an imported PRK longer than 72 bytes is hashed again for
  each output block. The 64-byte PRK from Extract avoids that extra work.

## What is in this checkpoint

The [version matrix](../docs/CRATE_VERSION_MATRIX.md) lists the 34 planned
uploads in dependency order: 28 updates and six first publications. Seven
published packages are reused; 15 private packages remain outside the upload.
The [official directory](../README.md#workspace) and [feature guide](../docs/facade-features.md)
distinguish implemented primitives from protocol placeholders.

- The new names cover Poly1305, ChaCha20-Poly1305, shared ASN.1, DER, BER
  and CER. See the [X.690 guide](../docs/x690.md) for codec choice, opt-in
  features, guarded output and the separate strict PKI path.
- The full Japanese CEX operand table is still unavailable. Only the six
  documented commands in the explicit profile are supported. Unknown commands
  do not become valid by selecting another wire syntax.
- Package rehearsal uses local candidate archives and the pinned published
  baseline, not path substitutions. Registry ownership and availability
  must still be checked when publishing.

## Verification scope

The [HKDF checks](../docs/assurance/hkdf-public-api.md) include independent
PRK and output answers, block 255, rejection past the limit, clearing and
compile-time restrictions. Both unpacked modern import paths were exercised
on Rust 1.90.0 and 1.100.1, with Cortex-M compile checks. The
[hosted record](../assurance/hkdf-public-api/v0.35.3-platforms.tsv)
has 20 binaries, five tests each, across Linux x86-64, ARM64 and RV64,
Apple Silicon and Windows x64 MSVC. These are development package results,
not timing qualification or certification.

The [optimized cleanup checks](../docs/assurance/hkdf-public-api.md#compiled-cleanup-v0353)
cover SHA-2 and SHA-3 owner and scratch clearing calls on Linux x86-64
in six compiler/profile configurations. They do not prove whole-frame erasure.
HKDF-SHA3 timing qualification remains open and is tracked in
[Discussion #10](https://github.com/valkyoth/brynja/discussions/10). The
existing modern HKDF timing results cover only SHA-2, not any of the four
SHA-3 widths. No HKDF-SHA3 timing-safety claim is made; this explicitly
retained assurance limitation is not an additional publication gate.

All 16 host compiler versions in the support matrix passed the modern
direct and façade checks and the separate legacy fixture. The registry
rehearsal ran 94 Rust examples from the 41 public package READMEs on
each endpoint; the workspace fixture also includes private examples.

Only for v0.35.3, the [checkpoint check](../scripts/release/x690_checkpoint.py)
verifies the [v0.35.2](RELEASE_NOTES_0.35.2.md) records using that signed
tag and matching codec inputs. It does not relabel old runs as new ones.
A change to the covered source, build settings, dependency closure or test
inputs blocks reuse. The original evidence is local and self-reported.

As at [v0.30.2](RELEASE_NOTES_0.30.2.md), the separate manual metadata
workflow still expects a legacy-hash fixture in push CI. That check does
not pass. The scoped release process does not restore that old job, modify
the frozen fixture or claim new SHA-1/MD5 native qualification.

The scoped review, release gate, green checks, signed tag and registry
publication are separate steps. Follow the [release sequence](../docs/release/scoped-release.md).
