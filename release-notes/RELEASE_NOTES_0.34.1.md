# v0.34.1 — Transactional DER framing writer (internally tagged)

`brynja_encoding_der::DerFramePlan` measures one public tag-length-value
frame without reading its payload. The writer emits minimal definite lengths
and supports all four tag classes and tag numbers through `u64::MAX`, except
the prohibited universal end-of-contents tag. The caller supplies the limits,
contents, and exact destination. Neither allocation nor backpatching is needed.

Constructed contents are traversed before any output is changed. The outer
frame and its children share one reader budget, including depth, node count
and work. Primitive bytes are opaque: this is not a typed serializer, schema
validator, or secret-output API. PKI's reader imports are unchanged.

## Evidence so far

The [external consumer](../assurance/der-foundation/consumer/src/writer.rs)
checks literal X.690 framing examples and boundary encodings in both
directions, drift between measured and actual sizes, rollback on malformed
children, all eight resource ceilings, and all 65,536 two-byte child strings.
The packaged checks pass on Linux x86-64 on Rust 1.90.0 and 1.100.1;
the no_std consumer compiles for Cortex-M on both endpoints. These are
writer results, not a carry-forward of the v0.34.0 reader matrix.

The [platform record](../assurance/der-foundation/v0.34.1-platforms.tsv)
records 56 cases per compiler on each of five hosted platforms: Linux
x86-64, ARM64 and RV64, Apple Silicon, and Windows x64 MSVC. All ten
Windows executables matched their staged SHA-256 digests and ran as ordinary
processes in the dedicated host-CPU Brynja guest. Its SMBIOS UUID matched
the launcher identity; VBS and Memory Integrity were running. This was not
an enclave test. The same Linux ARM64 and RV64 binaries also passed under QEMU.

Kani 0.68.0 verified both [writer harnesses](../crates/brynja-encoding-der/src/writer/proofs.rs)
with `cargo kani -p brynja-encoding-der`. One checks exact header sizing or
overflow for symbolic tag and payload length on the host. The other checks
rollback and exact output for all three-byte constructed contents and all
destination sizes up to five. It does not prove atomicity for arbitrary nested inputs.

On Rust 1.100.1, three independent changes to an unpacked test copy were
rejected by their intended assertions: encoding tag 31 in short form gave
the wrong size; omitting the outer work charge admitted an over-budget
sequence; and writing the first header byte before checking children changed
a rejected destination. None of those changes is in the crate.

The [scoped hostile-codec review](../security/pentest/v0.34.1.md) is in.
The follow-up binds the nested reader budget to the measured plan, checks
header subtraction, and ships five writer regression tests. Both Rust
endpoints pass the standalone archive tests. The hosted matrix above was
replayed for the hardened library. The scoped retest passed at `c29dfe5c`;
the internal release was tagged at `0cf84bd3`. No crates.io publication.
