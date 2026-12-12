# Brynja DER fuzz campaigns

Test-only, unpublished workspace. No production dependency or feature changes.
The design follows the local/remote campaign pattern in the sibling Base64
project; this implementation is scoped to Brynja and is not a generic target runner.

| Target | Checks |
| --- | --- |
| `der_frames` | Independent OCTET STRING / SEQUENCE headers, full reader traversal versus transactional frame writing, unchanged failed output |
| `der_values` | All 30 ordinary primitive types; canonical read/write and contents round trips; independent OCTET STRING encodings |
| `der_schema` | Declared INTEGER / optional OCTET STRING SEQUENCE and SET; reconstruction from decoded components; generated valid records as well as arbitrary bytes |

These are complementary to the packaged deterministic tests, not exhaustive
schema or historical repertoire coverage. The Japanese CEX deferral is unchanged.
No cryptographic secrets, external documents, network protocols, certificate
authentication, exploit synthesis or arbitrary executable selection are involved.
The harnesses call only Brynja's in-memory codecs, with 4 KiB input and explicit
depth, node and work bounds. Source can always be modified; these scope limits
are not a sandbox or a claim that code cannot be repurposed.

## Local use

Prerequisites: Python 3.12+, a C++ compiler, Rust `nightly-2026-12-01`,
`cargo-fuzz 0.13.2`, and the separately locked dependencies cached locally.
There is no automatic installer. The runner uses offline Cargo and native
AddressSanitizer builds on Linux x86-64/ARM64 and Apple Silicon.
Other platforms keep their ordinary package/replay tests; no new native
fuzz qualification is claimed for Windows or RISC-V.

```sh
cargo test --locked --manifest-path assurance/der-fuzz/Cargo.toml --lib
python3 scripts/assurance/test-codec-fuzz.py
python3 scripts/assurance/codec_fuzz.py smoke
python3 scripts/assurance/codec_fuzz.py start
python3 scripts/assurance/codec_fuzz.py status
python3 scripts/assurance/codec_fuzz.py verify
```

`smoke` runs each fixed target for ten seconds. `start` requires a clean,
committed Brynja checkout and starts a detached worker: three sequential
one-hour campaigns, one process at a time. Use `--target der_values`, for
example, to select one of the three named targets. No free-form fuzz flags
or commands are accepted. Start again to resume: matching successful release
results are verified and skipped; interrupted targets restart their full hour
with their saved corpus. Recorded failures and artifacts require review.

Evidence lives under `target/codec-fuzz/<source-sha>/<target>/<attempt>/`.
The launcher prints its PID and log location. Interrupting a worker terminates
its fuzz child; an incomplete attempt cannot qualify. Logs and artifacts remain
local for diagnosis. Do not copy secret input into the corpora. A release PASS
requires exit success, positive execution count, a complete hour, no artifacts
and unchanged source. Verification also checks log, executable and corpus
digests. This is self-run evidence, not independent review or attestation
against someone who can modify the checkout, compiler or stored records.

## Explicit remote builders

First provision the same tools and **exact clean Brynja commit** on the builder.
The launcher does not install software, clone, fetch, change branches or
enroll SSH host keys. Verify the host key independently and configure its
SSH alias normally. Only trusted build hosts belong in this local, ignored file:

```json
{
  "apple": {
    "ssh_alias": "macosbuilder",
    "checkout": "/Users/YOUR_USER/work/brynja"
  }
}
```

Save that as `target/codec-fuzz-builders.json`. Then:

```sh
python3 scripts/assurance/codec_fuzz_remote.py start apple --target der_values
python3 scripts/assurance/codec_fuzz_remote.py status apple --target der_values
python3 scripts/assurance/codec_fuzz_remote.py collect apple --target der_values
```

SSH uses strict host-key checking, batch authentication and no forwarding.
The remote starter checks the official Brynja origin, exact commit and clean
worktree before launching the fixed runner. Collection accepts only regular,
bounded evidence files, validates the campaign, and imports it under its source
digest. It never executes a downloaded binary. Local release verification can
then combine matching results from different builders. Those results establish
only the recorded hosts and compiler, not universal cross-platform coverage.

## Release boundary

`python3 scripts/pki/der_progress.py --require-evidence` requires all three
full campaigns. A smoke run, plain unit tests, a hand-written PASS statement
or an old-source campaign cannot satisfy it. Push CI checks the runner's
regressions; hour-long jobs remain explicit. The existing external review and
tag approval remain separate.

See the [Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz/guide.html)
for the underlying cargo-fuzz/libFuzzer model.
