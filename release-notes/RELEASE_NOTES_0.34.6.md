# v0.34.6 — DER public codec acceptance

**Internal release candidate.** The three one-hour runs are complete.
The owner accepted the [documented evidence limits](../security/pentest/v0.34.6.md)
for this milestone. The package check below does not authorize a tag;
the final gate and green GitHub checks are still required.

Internal milestone, not a crates.io release. This is a package-level check
of the scalar DER implementation from v0.34.0–5, not a change to the codec
or to the narrower `brynja-pki` API. No new backend, ASN.1 compiler, BER/CER
mode, key format or certificate validation is introduced.

From the repository root:

```sh
python3 scripts/pki/check-der-consumer.py --require-complete
```

This runs the examples on Rust 1.90.0 and 1.100.1 against unpacked archives.
It checks both public-only and opt-in `secret-output` builds, including
Cortex-M compilation. “Complete” here means the documented profile.

**Japanese control extension (B1b).** Default GeneralString rejects CEX.
By explicit agreement only, six JAPAN/MARC commands are admitted with JIS
X 0208:1990 active. The owner accepted the remaining table as a documented
exclusion, not a reason to block this milestone. Reopen when the original
JIS C 6225:1979 (JIS X 0207:1979) command and operand tables are available.
The [crate README](../crates/brynja-encoding-der/README.md) must keep the
distinction visible. The separate `python3 scripts/pki/der_progress.py --require-full-repertoire`
diagnostic must still fail. See the [decision and sources](../docs/assurance/der-registered-string-worklist.md#b1b--japanese-control-extension).

## What the public examples establish

The [universal-tag inventory](../assurance/der-foundation/consumer/src/universal-tags.md)
maps X.680 types to X.690 clauses, distinguishes reserved and forbidden tags,
and separates standalone coverage from compatibility reads. These are
executable examples, not a claim that every possible value has been tested.

| Boundary | Public evidence |
| --- | --- |
| Identifier, length, contents, depth, work and output | [Framing writer](../assurance/der-foundation/consumer/src/writer.rs): independent headers and all 65,536 two-octet child bodies compared with the full reader. A short destination cannot publish a prefix. |
| Eight basic and 22 extended types | [Standalone consumer](../assurance/der-foundation/consumer/src/lib.rs): construct, write, read and check canonical bytes against fixed examples. The extended inventory also requires 35 named test witnesses. |
| SEQUENCE, SET, collections, CHOICE, tagging, defaults and open encodings | [Schema cases](../assurance/der-foundation/consumer/src/schema.rs): membership, order, named bits, enumeration and bindings, including EXTERNAL, INSTANCE OF, EMBEDDED PDV and CHARACTER STRING. [String alternatives](../assurance/der-foundation/consumer/src/schema/strings.rs) require deliberate selection. |
| Signed width and length transitions | [Generated cases](../assurance/der-foundation/consumer/src/schema/acceptance.rs): compare reader and writer with the signed-width rule for every two-octet INTEGER candidate. Check independent length headers for 1,025 OCTET STRING sizes (0–1,024), truncation and unchanged short output. Larger typed examples cover both sides of 2¹⁶ and 2²⁴ bytes. |
| OBJECT IDENTIFIER | Byte-oriented codecs preserve canonical groups at 2⁶⁴−1 and 2⁶⁴. The numeric PKI reader accepts only the former. Revalidate before arc-level dispatch. |
| Guarded destination | [Nested example](../assurance/der-foundation/consumer/src/secret.rs) and eight binary leaf examples use synthetic data. Compare exact output to public examples and check clearing on drop and wrong-sized destinations. These do not implement a private-key decoder. |
| Compatibility | Replay 14 reader and nine typed cases per route through the DER leaf and PKI re-exports. The larger standalone schema API does not become a PKI dispatcher. |

The [conformance examples](../assurance/der-foundation/consumer/src/schema/conformance.rs)
check primitive acceptance and exact rejection reasons independently of round
trips. They cover all one-octet BOOLEAN values, bit padding for each final byte,
signed and unsigned conversions for all 65,536 two-octet inputs, and fixed
REAL, NULL, ENUMERATED and OID examples. A bounded SEQUENCE OF SET exercises
both tagged CHOICE arms and DEFAULT omission together. A mixed public/guarded
SET OF checks ordering, a late workspace error, reuse of the child and clearing.

## Where application policy begins

In the [example record](../assurance/der-foundation/consumer/src/schema/acceptance.rs),
the schema requires an INTEGER and an OCTET STRING. The application rejects
revisions outside 0–127 and payloads other than two octets, even when the
encoding is canonical. A declared optional context tag can preserve opaque
octets byte-for-byte; it does not validate any nested syntax. Other additions
are rejected. A two-level example accepts only its declared nesting, rejects
a third level and fails with insufficient stack or node storage. Recursive
types require a caller-chosen finite expansion.

## Execution policy and evidence boundaries

**Disposition: scalar only.** The codec uses the portable implementation
for every target. There is no DER-specific runtime dispatcher, required
instruction extension or accelerated implementation to select or qualify.
This describes source-level selection, not compiler instruction selection.

Both toolchains ran 273 ordinary library tests, three reader contracts and
30 public consumer cases. With guarded output, the runs add 11 library and
four consumer tests. The [conformance record](../assurance/der-foundation/v0.34.6-conformance-platforms.tsv)
at `28205186` covers all 34 cases on native Linux x86-64, ARM64 and RV64,
Apple Silicon and a host-CPU Windows x86-64 guest with VBS and Memory
Integrity running. The 50 target/compiler/suite combinations include the
compatibility suites. Another 20 QEMU runs used the same ARM64 and RV64
Linux binaries as the native runs. The [pre-review record](../assurance/der-foundation/v0.34.6-platforms.tsv)
at `85742926` covers only 28 consumer cases. Neither digest check reruns the tests.

The [ownership and cleanup checks](../assurance/der-foundation/README.md)
exercise the core path and optional adapter separately. Compiler checks are
structural evidence, not proof of physical erasure or timing properties.
Generated comparisons here are finite and deterministic. They do not imply
an external review, certification or permission to publish. The separate
[final evidence check](../assurance/der-foundation/README.md#separate-v0346-release-prerequisite)
requires three source-matched one-hour campaigns and is not part of push CI.
The [test-only runner](../assurance/der-fuzz/README.md) provides bounded
libFuzzer targets, local/remote startup, restart and validated collection.
It replaces the temporary manual report requirement, not the independent
review gate. Its smoke results are not release-duration results.

At `33dba5ab`, the local records for source digest
`3f68acb5d45f453bf2b308e25fa27f6f4eb5bd4580a29b5ff7cb014fa4aed765`
reported 112,071,178 frame, 74,754,340 value and 57,429,035 schema executions.
These records are self-reported, not independently signed. The value round
trip can preserve an incorrectly admitted body. The schema run uses a narrow
descriptor and does not cover guarded output. The additional package tests
above are deterministic examples, not expanded campaign coverage. The
follow-up review at `28205186` checked those examples and identified a stale
API-profile pin for the updated package checker. The pin and derived policy
digest were refreshed without changing the shipped codec or campaign inputs.
