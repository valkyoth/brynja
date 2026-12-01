# Toolchain Policy

Status: enforced policy

The MSRV is Rust `1.90.0`; the pinned full-gate toolchain is Rust `1.100.1`.
The repository checkout uses this compiler by default; Apple Silicon
resident-profile observations retain their separately documented compiler.
Historical native records and explicitly versioned evidence drivers retain their
actual compiler identities; the default pin does not relabel those observations.

For live AES checks, edit the existing sources, not the runners:
`rust-toolchain.toml` selects the release compiler, `workspace.package.rust-version`
in `Cargo.toml` selects the MSRV, and `scripts/ci/check-rust-version-matrix.sh`
lists the full compatibility matrix. The three AES diagnostic runners default to
the release compiler; passing an exact historical version replays that version.
The AES consumer reads the same endpoints and matrix. Verification registry
expectations and retained evidence record what was tested and are not rewritten
automatically when the pin changes.

Before every signed tag, `scripts/ci/check_latest_tools.sh` must query the official
stable manifest, crates.io tool versions, and action tags. A stale pin fails
closed and is updated in a dedicated reviewed change without raising the MSRV.
CI security and SBOM tools are recorded in `scripts/ci/ci-tools.lock` with exact
versions and independently maintained SHA-256 hashes of their crates.io
archives. `scripts/ci/install-ci-tools.sh` verifies each archive before building
it with its packaged lockfile; a version or checksum mismatch fails closed.

Every promised stable toolchain is checked explicitly. Nightly tools may add
evidence but cannot be required to build published crates.

The Rust 1.100.1 full gate denies all Clippy warnings except
`chunks_exact_to_as_chunks`. That style-only lint is explicitly allowed at the
gate boundary so a compiler refresh does not force semantically neutral churn
through already reviewed fixed-width cryptographic chunk loops. Correctness,
safety, panic, arithmetic, allocation, and project-specific source-policy
checks remain enforced.

Kani follows a separate verifier pairing because it is compiler-integration-sensitive.
The active release toolchain is Rust `1.100.1`, while
`cargo-kani 0.68.0` is pinned to the documented compatible Rust
`1.90.0-x86_64-unknown-linux-gnu` execution toolchain. This does not lower the
crate MSRV, hold back stable Rust, or turn policy-only status into proof.

`assurance/policy.toml` additionally pins Kani, AFL++, honggfuzz, Miri, and
sanitizers by exact source revision. Existing Miri and sanitizer campaigns
retain the qualified `nightly-2026-09-11` at Rust revision `67eda617e6a8f8ecec01e1ba7fafe2072a64adcc`;
this is an evidence pin, not a claim that it is the newest nightly.
These tools are external to Cargo
manifests. Ordinary builds do not download or execute them; each owning
milestone must recheck upstream state and record exact campaign evidence.
