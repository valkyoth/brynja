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

For the complete local and remote operator workflow, including status,
collection, troubleshooting and cleanup, see
[DER fuzz campaign operations](../../docs/assurance/der-fuzz-operations.md).

The manager can take a changing AWS address directly. Obtain the ED25519
fingerprint independently from the EC2 system log; do not copy it from the
network connection being authenticated. Registration compares that value to
the live key and writes a private, project-managed known-hosts entry:

```sh
python3 scripts/assurance/codec_fuzz_remote.py register frames \
  --host 203.0.113.10 --user ubuntu \
  --key ~/.ssh/id_ed25519_aws_server_build_eldryoth \
  --fingerprint 'SHA256:VALUE_FROM_EC2_SYSTEM_LOG'
```

The resulting `target/codec-fuzz-builders.json` and managed host keys are
local, ignored and mode 0600. Re-register the same logical builder name when
AWS assigns a new address. Private-key contents are neither copied nor logged.

`launch` prepares only a dedicated path ending in `/brynja`: it clones the
official repository if absent, fetches and detaches the exact local commit,
installs the pinned Rust nightly, rust-src and cargo-fuzz, and fetches the
locked fuzz dependencies. On a fresh machine, explicitly approve the fixed
system prerequisites and official TLS rustup bootstrap with
`--install-prerequisites --bootstrap-rustup`. System packages use root or
passwordless sudo and a supported package manager. Use
`--checkout /another/absolute/path/brynja` during registration when needed.

Start one fixed target on each registered machine:

```sh
python3 scripts/assurance/codec_fuzz_remote.py launch frames --target der_frames \
  --install-prerequisites --bootstrap-rustup
python3 scripts/assurance/codec_fuzz_remote.py launch values --target der_values \
  --install-prerequisites --bootstrap-rustup
python3 scripts/assurance/codec_fuzz_remote.py launch schema --target der_schema \
  --install-prerequisites --bootstrap-rustup
```

`launch` returns after the remote background job starts. Poll from any later
terminal; the remote runner reports whether its worker PID still exists or
whether matching release evidence is complete:

```sh
python3 scripts/assurance/codec_fuzz_remote.py status frames --target der_frames
python3 scripts/assurance/codec_fuzz_remote.py status values --target der_values
python3 scripts/assurance/codec_fuzz_remote.py status schema --target der_schema
```

After each reports PASS:

```sh
python3 scripts/assurance/codec_fuzz_remote.py collect frames --target der_frames
python3 scripts/assurance/codec_fuzz_remote.py collect values --target der_values
python3 scripts/assurance/codec_fuzz_remote.py collect schema --target der_schema
python3 scripts/assurance/codec_fuzz.py verify
```

`list` shows registered public connection metadata. `prepare` performs only
the fixed bootstrap, and `start` launches an already prepared checkout.
SSH uses the project-managed known-hosts file, strict checking, the chosen
identity, batch authentication and no forwarding.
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
