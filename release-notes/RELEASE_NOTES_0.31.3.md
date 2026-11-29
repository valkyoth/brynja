# v0.31.3 — RFC 8439 public API usability (in development)

This internal milestone tests the APIs that downstream Rust callers get from
packages. It does not publish to crates.io, change nonce policy, add a cipher
or qualify a new CPU. Prefer `brynja` with `chacha20poly1305` for authenticated
encryption. The consumer below deliberately opts into the two raw primitives
as well, to check the complete RFC chain; applications using the AEAD do not
need those raw features.

## Reproduce the downstream checks

```sh
python3 scripts/cryptography/check-rfc8439-consumer.py
# On an x86-64 Linux host with AVX2, also require the accelerated pair:
python3 scripts/cryptography/check-rfc8439-consumer.py --native-x86
```

The runner stages Cargo archives in an offline registry. Each route builds a
separate consumer using only the three leaves, only `brynja-crypto`, or only
`brynja`. It verifies the resolved package versions, registry origins and
archive checksums, and rejects a CPU dependency on the portable route.
Prerequisites: the two installed Rust endpoints (1.90.0 and 1.100.0), cached
registry dependencies and the Cortex-M target for the portable run. Native
mode also uses Python's test-only `cryptography` oracle for a long record;
this is not a crate dependency.

- Both official RFC 8439 AEAD examples check the block-zero Poly1305 key,
  padded authenticated transcript, full tag and counter-one ciphertext.
  The MAC streams across field boundaries, the borrowed one-time key storage
  is cleared, and raw ChaCha20 continues across a 63-byte split.
- Seal and open in disjoint and in-place buffers are checked against the RFC
  answers. Changed tags must reject without changing the destination. The
  final raw counter byte and the last allowed AEAD reservation have explicit
  exhaustion checks. The portable raw counter fixture also compiles without
  `std` for Cortex-M (compile-only).
- Positive and negative compile probes distinguish a consumed one-time key
  (`E0382`) from overlapping AEAD buffers (`E0502`).
- The explicit x86 pair additionally seals and opens an oracle record large
  enough to exercise grouped MAC processing in both AAD and payload. A missing
  pair fails the test; ordinary constructors still use the portable route.
  The leaf consumer also computes that record's ciphertext and tag with the
  standalone SSE2 stream and AVX2 MAC and compares both to the oracle.

## Platform coverage

The new downstream checks have run on Linux x86-64 and Windows x64 MSVC.
Finish the Linux/macOS AArch64 packaged paired checks and corresponding raw
leaf checks, plus the standalone RV64 MAC, before closing this milestone.
RV64 has no admitted AEAD pair.
The [v0.31.2 observations](../assurance/poly1305/v0.31.2-native.tsv) remain
evidence for the signed prior release, not new v0.31.3 executions. The only
change to their hashed inputs so far is the `brynja` version in the workspace
lockfile. The native record check accepts that exact digest pair; it still
rejects other changes to the lockfile, production sources and replay inputs.

### Windows x64 MSVC

The [12 Windows executions](../assurance/rfc8439-consumer/windows-x64-msvc.tsv)
used the production sources at `a70bd01d`. The consumer was cross-built on
Linux for `x86_64-pc-windows-msvc`, without global AVX2 flags, and each PE
test executable was **run inside Windows 11 x64** (build 26300.9974, KVM
with host CPU). For Rust 1.90.0 and 1.100.0, each of the three import
routes passed two portable RFC tests. In accelerated mode each route passed
those two cases and the long-record oracle; the leaf route also exercised
standalone SSE2 and AVX2. Total: 12 portable and 20 accelerated test
passes. The successful and rejected ownership probes were compiled for
MSVC, not counted as guest executions. This is functional evidence on an
AVX2-capable guest, not a timing claim or a new masked-CPU experiment.

To reproduce from a Linux builder, install both Rust endpoints with the
MSVC Rust target, and supply a trusted x64 MSVC CRT and Windows SDK library
tree with `crt/lib/x86_64`, `sdk/lib/um/x86_64` and `sdk/lib/ucrt/x86_64`.
Start with two **nonexistent** output directories:

```sh
python3 scripts/cryptography/check-rfc8439-consumer.py --export-windows portable --msvc-sdk /path/to/xwin
python3 scripts/cryptography/check-rfc8439-consumer.py --native-x86 --export-windows paired --msvc-sdk /path/to/xwin
```

Copy both directories (including their manifests) and
`scripts/cryptography/rfc8439_windows_replay.py` to a trusted Windows x64
guest. Run `python rfc8439_windows_replay.py portable portable` and
`python rfc8439_windows_replay.py x86 paired` there. The driver refuses
wrong-platform runs, checks the expected files and named tests and prints
each executable digest only after a successful run. Compare those rows with
the originating build's manifests: these are integrity checks, not signatures.
