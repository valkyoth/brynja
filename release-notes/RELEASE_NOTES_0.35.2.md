# v0.35.2 — CER façade and joint X.690 checks

Internal candidate. No registry upload or release authorization. The
[previous writer](RELEASE_NOTES_0.35.1.md) and reader now have a matching
optional import through `brynja`.

## What to select

- Use `cer` for `brynja::cer` or `cer-secret-output` for guarded binary
  writing. The standalone `brynja-encoding-cer` remains available with
  only shared ASN.1 by default.
- BER remains independently selectable. The existing PKI reader still
  uses strict DER. Use `brynja-encoding-der` directly for its full API.
  The [syntax guide](../docs/x690.md) includes tested examples.
- Choose the syntax, schema and limits before reading. Keep original
  bytes for protocols that require them. No automatic fallback, CMS
  policy, private decoding or extended CEX repertoire is introduced.

## What was checked

The [clause map](../assurance/cer-foundation/README.md) connects the
existing normative operations to reader and writer tests. The new
package consumer runs from unpacked crates on Rust 1.90.0 and 1.100.1.
It checks eight dependency graphs, seven unavailable imports, separate
public and guarded APIs, caller storage, canonical segment boundaries,
collection order and strict PKI rejection. It compares selected public
examples with the pinned pyasn1 implementation in both directions.

The [host-only supplement](../assurance/cer-foundation/interop.rs) adds
12 CER comparisons on each compiler and both import paths. They cover
BIT STRING boundaries, named-bit trimming, implicit segmentation, both
REAL forms, DEFAULT omission and retention, SET with an untagged CHOICE,
EXTERNAL and EMBEDDED PDV. For two segmented BIT STRINGs and decimal
REAL the reference bytes come from X.690, not the pyasn1 encoder.
The supplement is separate from the platform counts below.

The [platform record](../assurance/cer-foundation/v0.35.2-platforms.tsv)
covers Linux x86-64, ARM64 and RV64, Apple Silicon and the dedicated
Windows x86-64 MSVC guest. There are 119 passing cases per compiler
and environment. ARM64 and RV64 emulation are recorded separately;
Cortex-M was compiled only. These are first-party results.

The fixed [X.690 campaign manager](../assurance/der-fuzz/README.md) now has
separate frame, value and schema targets for each of DER, BER and CER. An
explicit `--jobs` ceiling can run them concurrently on one host or registered
remote builders. Parallelism changes wall-clock time only: every accepted
target still records a full one-hour run under the same source digest. Schema
targets also exercise guarded binary destinations and verify clearing on drop.

## Still required before tagging

The v0.35.1 deferral has expired. Ordinary CI and the platform record
cannot substitute for the bounded BER check or the separate source-matched
DER, BER and CER results. The fail-closed verifiers are integrated, but the
final results remain pending. Complete independent review and confirm green CI
on the reviewed candidate before collecting those results.
Any later change to covered inputs requires rechecking their evidence.

The shared Japanese profile still admits only the six agreed JAPAN/MARC
commands. The rest of JIS C 6225:1979 remains unsupported pending review
of the ordered standard. The next planned crates.io checkpoint is v0.35.3.
No crate names are reserved by this milestone. Before publication the
[registry checks](../scripts/release/registry_sequence.py) compare existing
owner sets to `brynja` and stop on first-upload name collisions. Use the
typed API for canonical bytes; the façade retains the same framing-only
`cer::raw` contract as the standalone crate.
