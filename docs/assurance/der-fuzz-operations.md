# DER fuzz campaign operations

This guide covers Brynja's three fixed, one-hour DER fuzz campaigns. The
manager does not accept arbitrary repositories, fuzz targets or remote
commands.

The required targets are:

| Target | Coverage focus |
| --- | --- |
| `der_frames` | DER framing, length and traversal rules |
| `der_values` | DER primitive and registered-value validation |
| `der_schema` | DER schema, `CHOICE` and typed composition |

Run the three targets on separate machines when you want them to complete in
parallel. A modest machine with two vCPUs, 4 GiB of RAM and 15--20 GiB of free
disk is normally sufficient for one target.

## Before starting

The release campaign is bound to the exact Git commit and source digest. Keep
the checkout clean and do not change commits or files while a local campaign
is running. The worker checks these conditions again before accepting its
result.

The local machine must already have the pinned Rust nightly, `rust-src`,
`cargo-fuzz` and the locked fuzz dependencies. Remote preparation can install
a fixed compiler/tool package set through a supported package manager and
root or passwordless sudo, but only with explicit
`--install-prerequisites` approval. It can download the official rustup
installer over TLS into a temporary file, but only with explicit
`--bootstrap-rustup` approval. Without those approvals, missing tools fail
closed and identify the required option.

## Run one target locally

Start a detached one-hour worker:

```sh
python3 scripts/assurance/codec_fuzz.py start --target der_frames
```

The command prints the worker PID, source digest and launcher log. The worker
continues after the command returns.

Check it later:

```sh
python3 scripts/assurance/codec_fuzz.py status --target der_frames
```

The normal states are:

- `worker PID ... exists`: the campaign is still running;
- `release PASS`: the complete result is stored and validated locally;
- `pending, interrupted or evidence needs inspection`: no qualifying result
  exists; inspect the printed launcher log and the matching directory under
  `target/codec-fuzz/`, then start a new attempt.

Verify a completed local result:

```sh
python3 scripts/assurance/codec_fuzz.py verify --target der_frames
```

Replace `der_frames` with `der_values` or `der_schema` to run a different
target. Incomplete attempts never qualify and do not replace an earlier
verified result.

## Register an AWS or native remote builder

Obtain the server's **ED25519 host-key fingerprint** independently. For EC2,
use the `SHA256:... (ED25519)` line between `BEGIN SSH HOST KEY FINGERPRINTS`
and `END SSH HOST KEY FINGERPRINTS` in the instance system log. This is the
server identity; it is different from the fingerprint of the client login key
listed under `Authorized keys`.

Register a logical builder name:

```sh
python3 scripts/assurance/codec_fuzz_remote.py register frames \
  --host AWS_PUBLIC_ADDRESS \
  --user ubuntu \
  --key ~/.ssh/id_ed25519_aws_server_build_eldryoth.pem \
  --fingerprint 'SHA256:ED25519_HOST_FINGERPRINT'
```

Use the username shown by this EC2 system-log line:

```text
Authorized keys from /home/USERNAME/.ssh/authorized_keys for user USERNAME
```

For a non-`ubuntu` account, also select its checkout path:

```sh
python3 scripts/assurance/codec_fuzz_remote.py register values \
  --host AWS_PUBLIC_ADDRESS \
  --user ec2-user \
  --key ~/.ssh/id_ed25519_aws_server_build_eldryoth.pem \
  --fingerprint 'SHA256:ED25519_HOST_FINGERPRINT' \
  --checkout /home/ec2-user/brynja
```

Registration contacts the server, compares its live ED25519 key with the
independently obtained fingerprint, and records the endpoint locally in:

```text
target/codec-fuzz-builders.json
target/codec-fuzz-known-hosts/BUILDER_NAME
```

Both locations are ignored by Git. Private-key contents are not copied into
the configuration or logs. Re-register the same logical name when AWS assigns
a new address.

List registrations without connecting to them:

```sh
python3 scripts/assurance/codec_fuzz_remote.py list
```

## Launch remote campaigns

Use one logical builder for each target:

```sh
python3 scripts/assurance/codec_fuzz_remote.py launch frames --target der_frames \
  --install-prerequisites --bootstrap-rustup
python3 scripts/assurance/codec_fuzz_remote.py launch values --target der_values \
  --install-prerequisites --bootstrap-rustup
python3 scripts/assurance/codec_fuzz_remote.py launch schema --target der_schema \
  --install-prerequisites --bootstrap-rustup
```

`launch` prepares an exact, detached checkout of the current local commit and
then starts its fixed background worker. The two provisioning options above
are explicit approval for the same bounded prerequisite and rustup setup used
by the Base64-ng campaign manager; omit either option on an already provisioned
host. It may take several minutes on a new builder while packages, the pinned
toolchain and the fuzz binary are installed and built.

If the builder was prepared separately, start without repeating preparation:

```sh
python3 scripts/assurance/codec_fuzz_remote.py prepare values \
  --install-prerequisites --bootstrap-rustup
python3 scripts/assurance/codec_fuzz_remote.py start values --target der_values
```

## Check remote progress

Status checks do **not** copy evidence:

```sh
python3 scripts/assurance/codec_fuzz_remote.py status frames --target der_frames
python3 scripts/assurance/codec_fuzz_remote.py status values --target der_values
python3 scripts/assurance/codec_fuzz_remote.py status schema --target der_schema
```

Wait for `release PASS`. A worker PID is only a progress hint, not accepted
evidence. If the machine stopped or the worker was interrupted, start a new
attempt. The manager does not treat an incomplete attempt as a pass.

## Collect remote evidence

After a remote target reports `release PASS`, collect it explicitly:

```sh
python3 scripts/assurance/codec_fuzz_remote.py collect frames --target der_frames
python3 scripts/assurance/codec_fuzz_remote.py collect values --target der_values
python3 scripts/assurance/codec_fuzz_remote.py collect schema --target der_schema
```

Collection creates a bounded archive remotely, copies it into the local
checkout, and verifies its commit and source binding, duration, execution
count, binary, log, corpus and absence of crash artifacts. A status check alone
never performs this step.

Verify the complete local evidence set after all remote collections finish:

```sh
python3 scripts/assurance/codec_fuzz.py verify --target all
```

Only a successful `verify --target all` means all three current-source
campaigns are present locally. The evidence is stored under
`target/codec-fuzz/`; it is local release evidence, not independent
attestation.

## Troubleshooting and cleanup

`Permission denied (publickey,...)` means host authentication succeeded but
the server rejected the client login. Confirm the username from the EC2
`Authorized keys` line and confirm that its displayed authorized-key
fingerprint belongs to the selected private key. Then re-register the logical
name with the correct user and checkout.

A stale registration is harmless: strict host-key checking prevents a reused
address with another host key from being accepted. Re-registering the same
name replaces it. To remove one manually, delete its entry from
`target/codec-fuzz-builders.json` and its matching regular file under
`target/codec-fuzz-known-hosts/`. This does not delete collected evidence.

Do not terminate a builder until its campaign reports `release PASS` and
`collect` has succeeded. After collection and `verify --target all`, the
remote machines are no longer needed.
