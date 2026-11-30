# Current SHA-1 and MD5 consumer

Use the [manifest in this directory](Cargo.toml) to run the portable legacy
consumer against the current crates. It builds the original test sources and
uses the original vectors, but has its own dependency pins and lockfile. On a
version bump, update this manifest and lock as needed; **do not update the
parent manifest or lock**. Those are part of the frozen v0.24.20 record.

## Result — 2026-11-30

Tested commit: `3146832b7186d5749886a2ef336e30bbceebe9c0`. Both consumers
passed on Linux x86-64 with Rust 1.90.0 and 1.100.1, in release mode using
the locked, offline dependency graph (SHA-1 and MD5 crates 0.1.1).

| Consumer | Result on each compiler |
| --- | --- |
| Portable public API | 3 library tests passed; the executable passed ordinary and hardened byte/bit checks for both families. |
| Final public API | 5 library tests passed; the executable passed 20 frozen cases and 160 batch cases. Required accelerated routes were rejected as expected. |

To reproduce from the repository root at that commit:

```sh
set -e
for rust in 1.90.0 1.100.1; do
    for manifest in assurance/legacy-hash-public-api/current/Cargo.toml assurance/legacy-hash-final/Cargo.toml; do
        cargo "+$rust" test --release --locked --offline --manifest-path "$manifest" --lib
        cargo "+$rust" run --release --locked --offline --manifest-path "$manifest"
    done
done
```

All eight historical files still match the [original checksums](../../../scripts/legacy-hash/frozen-v02420.toml).
This is a current functional result, not a new native-backend qualification or
approval to use these collision-broken algorithms for authentication.

## Separate x86-64 CPU fixture replay — 2026-11-30

On Linux x86-64, the locked release fixtures from `89fc3218a9e3dd5ac780d10fb1b5fd48eb189db9`
ran on a CPU supporting SHA, SSE2 and AVX2. On **each** compiler (1.90.0 and
1.100.1), SHA-1 passed 20 frozen cases and 529 NIST vectors using x86 SHA
instructions; AVX2 MD5 passed 20 frozen cases, 936 batch comparisons and
16 lane permutations. Without the evidence flags, both fixtures refused to
start an accelerated session on 1.100.1, as expected.

To reproduce on a host with those instructions, with no encoded rustflags set:

```sh
set -e
for rust in 1.90.0 1.100.1; do
    RUSTFLAGS='--cfg brynja_sha1_cpu_evidence -C target-feature=+sse2,+sha' \
        cargo "+$rust" run --release --locked --offline --manifest-path assurance/sha1-cpu-public-api/Cargo.toml
    RUSTFLAGS='--cfg brynja_md5_cpu_evidence -C target-feature=+avx2' \
        cargo "+$rust" run --release --locked --offline --manifest-path assurance/md5-cpu-public-api/Cargo.toml
done
```

The v0.30.6 publication commit (`3592d9e7`) changed only package versions
in the affected fixture locks and manifests and the selected local crate
manifests. Their previous bytes match the prior review pins. The SHA-1 and MD5
operational inventories now bind the new bytes; the historical source snapshot
and archived captures are unchanged. This replay is a functional result for
this host, not admission of either backend or evidence for other platforms.
