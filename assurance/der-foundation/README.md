# DER foundation: what a successful read establishes

The [universal-tag table](consumer/src/universal-tags.md) separates the
current reader from the milestone responsible for each encode/decode pair.
It is a test input: the package runner checks every row in order against
the public API, and checks that deleting a reserved row or promoting NULL
to an implemented primitive fails the comparison. The table does not
authorize a writer, key decoder or certificate validator.

This table tracks the original `CanonicalValue::decode_primitive` dispatch.
The standalone `BasicType` API is a separate codec. The external fixture
compares the tags it successfully constructs, decodes and writes against the
two primitive milestones in the same table. This proves at least one exact
wire example per tag, not every permitted value. See the
[repertoire limits and next gates](../../release-notes/RELEASE_NOTES_0.34.3.md#coverage-and-remaining-work).

## Checking v0.34.10 standalone BER and strict DER

The [platform record](v0.34.10-platforms.tsv) includes both the original
codec bundle and the [standalone BER package consumer](../ber-foundation/ACCEPTANCE.md).
The BER façade routes also check that PKI rejects indefinite and nonminimal
lengths even in the same executable. Neither route changes DER policy.

## Checking v0.34.9 BER output alongside strict DER

The [writer inventory](../ber-foundation/README.md#typed-decoding-and-encoding)
adds 36 packaged writer tests to the current 65 BER reader tests.
The external consumer also emits all 256 BER BOOLEAN forms beside DER's
two canonical forms, with both guarded features enabled and disabled.
The archive runner checks the private partial-write unwind separately.
Use `--ber-interop` for the additional independent comparison.

The [v0.34.9 platform record](v0.34.9-platforms.tsv) predates the guarded
INTEGER and constraint changes. It covers the code at `954f760d`, not the
three subsequent tests or their implementation. Each of the two compilers
on five hosted targets ran 19 executables and 187 tests:
98 BER, 5 shared ASN.1, 23 each through DER and PKI, and 38 external
consumer cases. The additional Linux ARM64 and RV64 QEMU replays use
the same executables as the native runs (266 rows, 190 distinct binaries).

## Checking v0.34.8 typed BER and strict DER together

The [v0.34.8 platform record](v0.34.8-platforms.tsv) covers both compilers
and five native targets. Each combination runs 14 executables and 150 tests:
61 BER, 5 shared ASN.1, 23 each through DER and PKI, and 38 external
consumer cases. Four of the consumer cases compare the independent BER
and DER boundaries. Native Linux ARM64 and RV64 use the same executable
digests as the QEMU runs. The 196 rows represent 140 distinct binaries.
The [typed inventory](../ber-foundation/README.md#typed-decoding-and-encoding)
maps the BER tests to types and clauses. Writing was not part of this matrix.

## Checking v0.34.7 codec isolation

The [BER clause map](../ber-foundation/README.md) describes the two
independently selected codecs. The archive command below now resolves five
first-party archives: ASN.1, DER, BER, PKI and optional core. It verifies
the exact v0.34.6 set of 284 DER library tests with all features, and also
tests both strict entry points in a consumer that depends on BER.
The [v0.34.7 platform record](v0.34.7-platforms.tsv) adds the two isolation
tests and separate ASN.1 and BER suites. It covers the original candidate
at `b3678da0`, before the ASN.1 API refinements. Earlier matrices are unchanged.

## Checking v0.34.6 public codec acceptance

Run `python3 scripts/pki/check-der-consumer.py --require-complete` from the
repository root. This checks the documented DER profile against unpacked
crates, not an unrestricted historical character repertoire. Six JAPAN/MARC
CEX commands require explicit agreement. All other CEX commands stay out of
scope until the original JIS tables are available.

The [acceptance examples](consumer/src/schema/acceptance.rs) add six public
cases and one guarded-output case. The [conformance examples](consumer/src/schema/conformance.rs)
add three public cases and one guarded collection, with expected encodings
independent of the codec. See the [coverage and caller obligations](../../release-notes/RELEASE_NOTES_0.34.6.md).
The [conformance record](v0.34.6-conformance-platforms.tsv) covers all 34
consumer tests at `28205186`. The [pre-review record](v0.34.6-platforms.tsv)
retains the earlier 28-test run at `85742926`. Checking either record does
not rerun the binaries.

### Separate v0.34.6 release prerequisite

`python3 scripts/pki/der_progress.py --require-evidence` prints the current
source digest and checks the three [DER fuzz campaigns](../der-fuzz/README.md)
before tagging. This is a final gate, not a push-CI requirement. Each target
needs a complete hour with current sources, successful exit, no artifacts
and verified log, binary and corpus digests. Smoke runs cannot substitute.
The runner replaces the temporary manually supplied report format; it does
not replace independent review. This is self-run campaign evidence, not
proof that reader and writer cannot share an error or that a builder is trusted.

## Checking v0.34.5 secret output

The archive gate below runs public tests without core, then enables
`secret-output` against the extracted core and DER crates. The hosted
bundle contains three archives. The 23 v0.34.5 consumer tests included the
[two private-output cases](consumer/src/secret.rs). These use fixed test
bytes, never keys. The optional storage adapter is a separate local consumer.
Push CI and the candidate gate require the archive replay and all three
checks below. For a local replay, fetch the locked dependencies first.

```sh
cargo fetch --locked --manifest-path assurance/der-foundation/ownership/Cargo.toml
python3 scripts/pki/check-der-cleanup.py
python3 scripts/pki/check-der-ownership.py
python3 scripts/pki/check-der-ownership.py --features adapter
```

The ownership checks require the core test in both runs and the adapter
handoff test only in the second. An empty test run does not pass.
The cleanup check needs both Rust endpoints and all six target standard
libraries. It inspects release compiler output, not the linked hosted suite.
See the [ownership inventory](../../release-notes/RELEASE_NOTES_0.34.5.md).

## Checking v0.34.4 schemas

The [schema tests](consumer/src/schema.rs) use only the packaged public
API. The [string cases](consumer/src/schema/strings.rs) distinguish a
field's selected alternatives from the unchanged PKI compatibility table.
Run `python3 scripts/pki/check-der-consumer.py --require-complete` to
require all ten named schema consumer cases and seven schema library tests
alongside the previous witnesses. See the [schema notes](../../release-notes/RELEASE_NOTES_0.34.4.md).

The [initial v0.34.4 platform file](v0.34.4-platforms.tsv),
[schema update](v0.34.4-schema-update-platforms.tsv) and
[open-pair update](v0.34.4-open-pair-platforms.tsv) each record 50 optimized
executables and 20 emulated runs using the same Linux ARM64/RV64 binaries.
Each compiler and target ran 21 consumer cases and the 46 original
direct and compatibility cases. The earlier matrix stays separate.

## Resuming v0.34.3

Run `python3 scripts/pki/der_progress.py` first. The
[queue](v0.34.3.toml) separates already shipped test names from unresolved
rules. Follow the [wire-rule notes](../../docs/assurance/der-registered-string-worklist.md)
for the remaining part of a registration. The status command reads records;
it does not run Rust tests. A count of assigned tags is not a completeness test.

For each closure, move the same key to `resolved` with its authority, a
disposition (`implemented` or `not-applicable`) and a distinct test shipped in
the crate. Advance `CHECKPOINT` in `scripts/pki/der_progress.py` with the same
change. Keep old witnesses. Exercise the public consumer too, including a
negative boundary. `python3 scripts/pki/check-der-consumer.py` checks the
names against passing unpacked tests on **both** Rust endpoints. The option
`--require-complete` additionally rejects open rules; this is automatic
when the release version reaches 0.34.3.

B1b is the only approved `profile-only` disposition. The archive gate
requires the JAPAN/MARC CEX tests and prints the outstanding command
table even when there is no remaining v0.34.3 work. Run
`python3 scripts/pki/der_progress.py --require-full-repertoire` to see
the outstanding table. This diagnostic intentionally fails separately
from profile acceptance. Starting at v0.34.6, the gate requires the README
exclusion until the original JIS tables are available for review.
Removing, widening or renaming this exception
requires changing the gate and its regression tests. No terminal behavior,
future schema milestone or external review is inferred from this queue.

The [pre-review platform file](v0.34.3-platforms.tsv) records the package
from `305111ac`: 50 optimized executables, plus 20 QEMU replays of the
same ARM64/RV64 binaries. The progress check verifies exact platform,
compiler, suite, count, replay digest and the frozen file hash. It cannot
establish how a different source tree would execute. Record subsequent
changes separately rather than silently updating the earlier evidence.

## Rules without a unique universal tag

| Rule (X.690) | Today | Owner of remaining work |
| --- | --- | --- |
| Framing (8.1; 10.1) | Four tag classes, minimal high tags and definite lengths; original identifier, length and contents remain available together. Reader can traverse multiple roots. | 0.34.1: checked size and transactional write. Callers requiring one root must also check end of input. |
| Primitive and constructed string forms (10.2) | The admitted primitive readers check form and contents. Framing alone does neither type selection nor repertoire validation. | 0.34.2–3: paired basic and extended string codecs; 0.34.4: structured CHARACTER STRING. |
| SEQUENCE / SEQUENCE OF, SET / SET OF (8.9–8.12; 10.3; 11.6) | Container framing, strictly increasing direct tags for SET, padded encoded-octet order for SET OF. The shared tag cannot identify a schema. | 0.34.4: component and element schemas, exact membership and ordering in both directions. |
| CHOICE, implicit and explicit tagging, open types (8.13–8.15) | Application/context/private tags can be framed. No inferred schema, selected alternative or implicit universal value. | 0.34.4: schema-directed dispatch, tagging and open-type bindings. |
| OPTIONAL and DEFAULT (8.9, 8.11; 11.5) | Framing cannot establish whether a missing field is allowed or an encoded field equals its default. | 0.34.4: enforce presence, defaults and omission when encoding. |
| Type-specific canonical restrictions (11.1–11.4; 11.7–11.9) | Only the primitives marked in the inventory are recognized, subject to their existing bounds (e.g. OID subidentifiers fit in `u64`). | 0.34.2–3: independent positive and negative fixtures per type; other character registers or repertoires require their own authority. |

The **public borrowed-input** profile was the only one implemented at v0.34.0. Read the
original `DerElement::encoded()` bytes when another layer needs the signed
input; re-encoding is not a substitute. The **public output** profile starts
at 0.34.1; **schema-aware** operations at 0.34.4; **secret serialization**
with separate output ownership and clearing at 0.34.5. PKI and protocol
consumers own certificate, algorithm and signature semantics. The full DER
acceptance gate is 0.34.6. BER/CER and ASN.1 compiler generation are not
fallback modes of this reader.

## Resource contract

The caller supplies all eight ceilings once; none has an implicit default.
`Reader::<STACK>::new` requires nonzero stack, identifier and length limits,
and `1 <= depth <= STACK`. There is no process-wide resource policy.

| Ceiling | Charged by one reader |
| --- | --- |
| Input bytes | Whole borrowed slice at construction. |
| Depth | Simultaneously open constructed values; also bounded by the const stack capacity. |
| Nodes | One per primitive or constructed start. |
| Children | Direct child count per parent, including the synthetic root. |
| Identifier octets | Complete identifier, including the first octet; tag numbers must also fit in `u64`. |
| Length octets | Complete length field including its first octet; the decoded length must fit in `usize`. |
| Value bytes | Contents length of each individual value before entering or exposing it. |
| Work | Full encoded length at each admitted node; nested bytes are charged again as children are visited. |

These are per-reader bounds. Creating another reader for a typed container
does not debit an earlier reader's work budget. They do not measure CPU time
or bound arbitrary caller retries.

## Reviewed sources and rights

The universal assignments and character-string names were checked against
tables 1 and 8 of [X.680 (02/2021)](https://www.itu.int/rec/T-REC-X.680-202102-I/en).
On 2026-12-02 two TLS downloads of the official English PDF agreed (2,088,934
bytes; SHA-256 `b69dc4754f0709a7e344c886f277ed9e37a4336029593ba91bc6df6065f9ee14`).
The second used an address resolved independently via DNS-over-HTTPS.
The [ITU catalog](https://www.itu.int/rec/T-REC-X.680) listed no separate
in-force erratum for that edition. The central standards ledger binds this
edition to the v0.34.0 inventory and BRY-REQ-ENC-0002. Admission identifies
the type names; it does not add decoders for them.

The wire-rule references use the project's pinned [X.690 and Erratum 1](https://www.itu.int/rec/T-REC-X.690).
Both local files matched `references/LOCAL_SHA256SUMS`; the erratum corrects
Figure 4's high-tag identifier illustration. The inventory is project-authored.
PDFs remain local-only: public download is not permission to redistribute
the text or figures in Git or a crate.

## Replaying the packaged platform checks

Install the [pinned comparison dependency](../ber-foundation/README.md#checks),
then export both bundles from the repository root using two **new** file names:

```sh
python3 scripts/pki/check-der-consumer.py --require-complete --ber-interop --export /path/to/codec.tar
python3 scripts/pki/check-ber-consumer.py --ber-interop --export /path/to/ber.tar
```

Each command checks the unpacked packages on both compiler endpoints and
on Cortex-M before exporting the offline inputs. Transfer both over a trusted
channel and extract each into a separate fresh private directory. No source
checkout or registry access is needed on the test host; install the toolchains first.

For each native target, run these separately from the corresponding directory:

- `python3 der_hosted.py` in the codec bundle: 19 suites per compiler.
  The DER leaf and PKI each run 14 framing and 9 typed-value cases, plus
  38 external consumer, 5 shared ASN.1 and 101 BER cases across the bundle.
- `python3 der_hosted.py --ber-consumer` in the BER bundle: 4 suites per
  compiler, 58 cases across the public and guarded leaf and façade routes.

The runner checks Cargo's resolved paths and reports SHA-256, compiler,
target, suite and passing count for each optimized executable.

On the Linux builder, `--qemu aarch64-unknown-linux-musl` or
`--qemu riscv64gc-unknown-linux-gnu` runs the same suites under user-mode
emulation. Add `--keep-qemu-binaries NEW_DIR` to each command with separate
destinations to retain 38 codec and 8 BER executables from the two compilers.
For native replay, check each hash on the destination and run each ELF with
`--test-threads=1`; require the expected pass count, zero failed, ignored
or filtered tests, and exit status zero.

For Windows cross-linking on the configured Linux builder, use
`--stage-windows NEW_DIR`. This prints **build-only** rows. Transfer the
executables to the dedicated Brynja Windows guest, confirm its identity and
Device Guard state per the release plan, and run them as ordinary processes.
Use `certutil -hashfile FILE.exe SHA256` to match each staged digest, then
`FILE.exe --test-threads=1` with the same count and exit checks. Neither
PowerShell script execution nor an enclave is required.

On the Brynja lab host, boot the existing Windows 11 VBS guest from the
repository root:

```sh
python3 release-reports/windows11-local-vm/launch.py --no-clipboard
```

The launcher and disk are deliberately local: Git ignores `release-reports/`,
and the launcher invokes QEMU directly, so an empty libvirt list is expected.
Do not use `--install` or substitute another project's VM. If the launcher
is missing, ask the maintainer for the existing lab guest. For SSH, see the
**NETWORK** section of the launcher's local `README.txt` for the forwarded
port and configured identity file; the default SSH identity may not match.
Use the development account, not the Windows display name. Before transferring
binaries, verify the SSH host key, match the guest SMBIOS UUID to the launcher's
saved identity, and confirm that VBS and Memory Integrity are running.
