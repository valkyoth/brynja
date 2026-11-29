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
registry dependencies and the Cortex-M target for the default portable run.
Use `--host-only` for a portable replay without the Cortex-M compile check.
Native runs read a digest-pinned public long record; only the optional
`--verify-oracle` rederivation needs Python's `cryptography` package. Neither
the oracle nor Python is a crate dependency.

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
- The explicit x86 and NEON pairs additionally seal and open an oracle record large
  enough to exercise grouped MAC processing in both AAD and payload. A missing
  pair fails the test; ordinary constructors still use the portable route.
  The leaf consumer also computes that record's ciphertext and tag with the
  standalone SSE2 stream and AVX2 MAC, or the NEON stream and MAC on ARM,
  and compares both to the oracle.

## Platform coverage

The same three packaged import routes passed on both Rust endpoints on
[Linux x86-64](../assurance/rfc8439-consumer/linux-x86_64.tsv),
[Linux ARM64](../assurance/rfc8439-consumer/linux-arm64.tsv),
[Apple Silicon](../assurance/rfc8439-consumer/apple-arm64.tsv) and
[Windows x64](../assurance/rfc8439-consumer/windows-x64-msvc.tsv).
Each platform ran 12 executables: 12 portable test passes and 20 accelerated
test passes. These are functional checks, not new timing or erasure claims.
Rejection tests check what the caller's buffers contain upon return; they
are not evidence about speculative execution.

The [physical RV64 Linux replay](../assurance/rfc8439-consumer/linux-rv64-mac.tsv)
is scoped to the standalone packaged Poly1305 owner: at both endpoints the
SpacemiT X60 ran the RFC and partitioned long-update test and the owner
probe, then cleanly refused the same owner executable with vector access
disabled for a child. RV64 has no admitted AEAD pair. Reproduce with
`check-poly1305-packages.py --rvv-export NEW_DIR` under `scripts/cryptography`,
then run `assurance/poly1305/tests/native_rvv_policy.py NEW_DIR` with
Python on an RV64 Linux host that permits the vector-policy control.

The [v0.31.2 observations](../assurance/poly1305/v0.31.2-native.tsv) remain
evidence for the signed prior release, not new v0.31.3 executions. The only
change to their hashed inputs so far is the `brynja` version in the workspace
lockfile. The native record check accepts that exact digest pair; it still
rejects other changes to the lockfile, production sources and replay inputs.

### Linux ARM64 and Apple Silicon

Apple built and executed the three packaged consumers locally with
`--host-only` and `--native-neon`. Linux ARM64 executed static musl ELFs
on a native EC2 builder; the ownership compile probes ran on the cross-builder
for the target. With `aarch64-unknown-linux-musl` installed on both Rust
endpoints, prepare two new directories:

```sh
python3 scripts/cryptography/check-rfc8439-consumer.py --export-linux-arm portable
python3 scripts/cryptography/check-rfc8439-consumer.py --native-neon --export-linux-arm paired
```

Copy both directories and `scripts/cryptography/rfc8439_native_replay.py`
to the Linux ARM64 machine, preserving executable permissions. There run:

```sh
python3 rfc8439_native_replay.py --target aarch64-unknown-linux-musl portable portable
python3 rfc8439_native_replay.py --target aarch64-unknown-linux-musl neon paired
```

Match the digests in the returned rows to the manifests on the originating
builder. No toolchain or external Python package is required on the target.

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
`scripts/cryptography/rfc8439_native_replay.py` to a trusted Windows x64
guest. Run `python rfc8439_native_replay.py portable portable` and
`python rfc8439_native_replay.py x86 paired` there. The driver refuses
wrong-platform runs, checks the expected files and named tests and prints
each executable digest only after a successful run. Compare those rows with
the originating build's manifests: these are integrity checks, not signatures.
