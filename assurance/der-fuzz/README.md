# Brynja X.690 fuzz campaigns

This unpublished workspace contains the fixed, bounded libFuzzer harnesses for
Brynja's DER, BER and CER codecs. The historical directory name is retained so
old records remain traceable. It is not a general fuzz launcher: target names,
repository origin, commit, compiler, cargo-fuzz version, limits and evidence
format are all fixed by the project scripts.

## Required campaigns

Each row is a separate one-hour result. Parallel execution reduces wall-clock
time; it does not divide or shorten the hour assigned to any target.

| Target | Coverage focus |
| --- | --- |
| `der_frames` | Strict definite framing, traversal and transactional frame output |
| `der_values` | DER primitive and registered-value validation and canonical output |
| `der_schema` | DER structures, typed reconstruction and guarded-output cleanup |
| `ber_frames` | BER definite/indefinite framing and whole-versus-chunked equivalence |
| `ber_values` | BER basic types, primitive and constructed strings, exact received bytes |
| `ber_schema` | BER SEQUENCE/SET reading, typed writing and guarded-output cleanup |
| `cer_frames` | CER canonical framing and whole-versus-chunked equivalence |
| `cer_values` | CER basic types and independent 1,000-octet segmentation answers |
| `cer_schema` | CER canonical structures, ordering, writing and guarded cleanup |

The harness uses only synthetic public bytes. It does not parse files, open
sockets, accept arbitrary commands or fuzz private material. The BER and CER
frame targets compare identical inputs across whole and split feeds. Their
value and schema targets add independent short/long length and segmentation
answers so a mutually wrong reader/writer round trip is not the only oracle.

## Local checks

Before a campaign, run the deterministic controls and a short smoke replay:

```sh
cargo test --locked --offline --manifest-path assurance/der-fuzz/Cargo.toml --lib
python3 scripts/assurance/test-codec-fuzz.py
python3 scripts/assurance/codec_fuzz.py smoke --target all --jobs 3
```

A release campaign requires a clean committed checkout. On a 16-core machine,
three simultaneous single-threaded workers are a conservative starting point:

```sh
python3 scripts/assurance/codec_fuzz.py start --target der --jobs 3
python3 scripts/assurance/codec_fuzz.py status --target der
python3 scripts/assurance/codec_fuzz.py verify --target der
```

Groups are `der`, `ber`, `cer` and `all`. A single target remains selectable.
`start --target all --jobs 3` schedules three waves and normally takes a little
over three hours. `--jobs` is an explicit ceiling from 1 through 16; the
manager never guesses from the host CPU count. Each worker may use up to the
fixed 1 GiB RSS limit, and concurrent initial builds can briefly use more CPU
and memory than the fuzz processes themselves.

## Fast distributed layout

The shortest practical layout uses three workers on each of three machines:

```sh
# local host
python3 scripts/assurance/codec_fuzz.py start --target der --jobs 3

# two already registered remote builders
python3 scripts/assurance/codec_fuzz_remote.py launch ber-builder --target ber --jobs 3
python3 scripts/assurance/codec_fuzz_remote.py launch cer-builder --target cer --jobs 3
```

After preparation, all nine campaigns run concurrently and normally finish in
about one hour. Using more workers on the same host is not automatically better:
coverage can fall when CPU, memory bandwidth or storage is oversubscribed.
Three workers on a 16-core host leaves headroom for compilation and the OS.

Remote preparation, registration, status and collection are described in the
[X.690 fuzz operations guide](../../docs/assurance/x690-fuzz-operations.md).

## Evidence boundary

Evidence lives below `target/codec-fuzz/<source-sha>/<target>/<attempt>/` and is
ignored by Git. The source digest binds the manager, remote manager, all nine
harnesses, their seeds and locks, the ASN.1 foundation, and all three codec
source trees. A change to any bound input makes every old result stale. This is
intentional for the joint X.690 release gate.

An accepted result requires the exact one-hour mode, nonzero executions, an
unchanged binary/log/corpus, no crash artifacts, the exact commit and a clean
checkout. Remote collection verifies the same fields before importing evidence.
It is first-party evidence, not independent attestation.

The final checks are separate:

```sh
python3 scripts/pki/der_progress.py --require-evidence
python3 scripts/pki/codec_fuzz_progress.py --require ber
python3 scripts/pki/codec_fuzz_progress.py --require cer
python3 scripts/pki/codec_fuzz_progress.py --require ber-bounded
```

No fuzz result authorizes a tag by itself. Independent review, green CI and the
rest of the release gate remain required.
