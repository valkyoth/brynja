# DER, BER and CER fuzz campaign operations

This guide covers Brynja's nine fixed, one-hour X.690 campaigns. The manager
accepts no arbitrary repository, target, command, input URL or libFuzzer flag.

## Plan the workers

Each target uses one libFuzzer process. Running targets concurrently saves
wall-clock time without weakening the one-hour requirement for each result.

| Available machines | Suggested commands | Approximate campaign wall time |
| --- | --- | --- |
| One 16-core host | `start --target all --jobs 3` | Three one-hour waves |
| Local plus one remote | Three local and up to three remote workers | Two waves |
| Local plus two remotes | DER, BER and CER groups with `--jobs 3` | One wave |

Allow additional time on a new builder for system packages, Rust, cargo-fuzz,
dependency fetching and compilation. Each process has a 1 GiB RSS ceiling, so
memory can be a tighter limit than CPU. Start with three workers on a 16-core
host; raise the count only after checking load and memory pressure.

## Prepare the local checkout

The pinned nightly, `rust-src`, cargo-fuzz and locked dependencies must be
available. Deterministic checks and smoke runs may be performed before the
candidate commit:

```sh
cargo test --locked --offline --manifest-path assurance/der-fuzz/Cargo.toml --lib
python3 scripts/assurance/test-codec-fuzz.py
python3 scripts/assurance/codec_fuzz.py smoke --target all --jobs 3
```

The full run must start from a clean commit. The source digest covers all three
codec trees and all nine harnesses, so do not edit or switch commits while any
campaign is running.

## Run locally

Run one codec's three campaigns in parallel:

```sh
python3 scripts/assurance/codec_fuzz.py start --target der --jobs 3
python3 scripts/assurance/codec_fuzz.py status --target der
python3 scripts/assurance/codec_fuzz.py verify --target der
```

Replace `der` with `ber` or `cer`, or select a single target such as
`ber_schema`. Use `all` to schedule all nine. `status` reports each target;
a worker PID is only a progress hint. Only `release PASS` is accepted.

## Register a remote builder

Obtain the server's ED25519 **host-key** fingerprint independently. For EC2 it
is the `SHA256:... (ED25519)` line between the host fingerprint markers, not
the authorized login-key fingerprint.

```sh
python3 scripts/assurance/codec_fuzz_remote.py register ber-builder \
  --host AWS_PUBLIC_ADDRESS \
  --user ubuntu \
  --key ~/.ssh/id_ed25519_aws_server_build_eldryoth.pem \
  --fingerprint 'SHA256:ED25519_HOST_FINGERPRINT' \
  --checkout /home/ubuntu/brynja
```

The endpoint is stored in ignored, mode-restricted files below `target/`.
Private-key contents are not copied. Re-register the same logical name when a
cloud address or host key changes. List saved builders without connecting:

```sh
python3 scripts/assurance/codec_fuzz_remote.py list
```

## Prepare and launch remotely

For a fresh server, explicitly authorize the fixed prerequisite and official
rustup bootstrap steps:

```sh
python3 scripts/assurance/codec_fuzz_remote.py launch ber-builder \
  --target ber --jobs 3 --install-prerequisites --bootstrap-rustup
```

On an already provisioned server omit those two switches. Preparation checks
out the exact current commit from the official Brynja origin, installs the
pinned toolchain and cargo-fuzz release, and fetches the locked harness graph.
The candidate commit must already be reachable from the official remote.

Preparation and starting can be separated:

```sh
python3 scripts/assurance/codec_fuzz_remote.py prepare ber-builder
python3 scripts/assurance/codec_fuzz_remote.py start ber-builder --target ber --jobs 3
```

## Status and collection

Status never copies evidence:

```sh
python3 scripts/assurance/codec_fuzz_remote.py status ber-builder --target ber
```

After every target in that group reports `release PASS`, collect the group:

```sh
python3 scripts/assurance/codec_fuzz_remote.py collect ber-builder --target ber
```

Collection builds a bounded archive on the remote, transfers it using the
pinned SSH identity, validates regular-file paths, commit/source/duration,
binary, log and corpus hashes, execution count and empty artifact directories,
then imports it locally. It never executes a downloaded binary.

With three groups distributed across machines, collect each and verify all
nine locally:

```sh
python3 scripts/assurance/codec_fuzz_remote.py collect ber-builder --target ber
python3 scripts/assurance/codec_fuzz_remote.py collect cer-builder --target cer
python3 scripts/assurance/codec_fuzz.py verify --target all
```

Do not terminate a remote builder until collection succeeds. If a worker was
interrupted, start the same target again; incomplete attempts never qualify.
A retained crash artifact or FAIL requires inspection rather than automatic
replacement.

## Troubleshooting

- `Permission denied (publickey,...)`: host authentication succeeded but the
  login user/key pair was rejected. Confirm the username and client key.
- `dirty checkout`: the commit/source binding would be ambiguous. Remove only
  your own generated or uncommitted changes, then retry.
- `pending, interrupted or evidence needs inspection`: inspect the launcher
  path printed by `start` and the target's attempt directory.
- Slow throughput with many jobs: reduce `--jobs`; oversubscription can lower
  useful coverage even though wall time appears parallel.

A stale builder registration is harmless because strict host-key checking
rejects a different server at the reused address. Removing a registration does
not remove already collected local evidence.
