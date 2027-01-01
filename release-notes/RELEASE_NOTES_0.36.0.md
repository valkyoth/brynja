# v0.36.0 · Shared ASN.1 type model

**Internal candidate.** No registry uploads, new façade features or codec
default changes. The public baseline is [v0.35.3](RELEASE_NOTES_0.35.3.md).
See the [version matrix](../docs/CRATE_VERSION_MATRIX.md) and
[roadmap](../docs/RELEASE_PLAN.md#v0360---shared-asn1-type-model).

## What changed

The new [brynja-encoding-asn1-schema](../crates/brynja-encoding-asn1-schema/README.md)
leaf represents public ASN.1 declarations independently of their encoding.
It is an unpublished, dependency-free `no_std` library. The existing
`brynja-encoding-asn1` value helpers remain separate.

- `Schema::check` links sorted tables using caller-assigned module and
  type keys. It checks normalized names, imports, visibility, missing
  targets, recursion and tag ambiguity, even for unused declarations.
- `resolve` and `component` expose the effective base and tags, including
  selection, automatic tagging and explicit wrappers. An imported type
  retains its declaring module's defaults. An untagged CHOICE has no
  invented universal tag.
- Callers provide one slot per definition and separate count, text and
  work limits. No allocator, recursive call stack or unsafe code is
  required. A failed check returns no handle and permits immediate reuse.
  Slots can change on error and are not cleared as secret storage.
- The [PKI guide](../crates/brynja-pki/README.md) clarifies where its
  strict reader ends and where to find standalone codecs. Existing
  DER, BER, CER, PKI and protocol implementations do not use the new model.

## Additional codec change: JIS C 6225:1979

The [shared control parser](../crates/brynja-encoding-asn1/src/iso2022/jis.rs)
now checks all 52 assigned IR 74 CEX selectors and their operands under an
[explicit GeneralString agreement](../docs/x690.md#japanese-control-extensions).
The six-pair JAPAN/MARC option does not widen. Ordinary readers still reject
CEX, including private and unassigned selectors. There is no terminal
emulator, command execution or automatic activation from a received tag.

The assignment sweep, negative boundaries and joint DER/BER/CER fixture
are [separate from the schema platform record](../docs/VERIFICATION_STATUS.md#jis-c-62251979-control-extensions-v0360-candidate).
The historical v0.35.2 codec campaigns do not cover the new parser.
The registry versions at v0.35.3 do not contain this profile.

## Scope and evidence

The [clause map](../assurance/asn1-schema/README.md) binds the supported
X.680 and X.681 operations to BRY-REQ-ENC-0010. X.681 covers only field
shapes and the identity of INSTANCE OF. These are normalized tables, not
an ASN.1 source parser, schema inferred from bytes, or general information
object evaluator. Text normalization, component expansion, numeric keys
and disambiguating source-level module names belong to the caller.
Finite recursion is checked before constraints. OPTIONAL and DEFAULT
share an omittable marker until the values milestone.

The [offline package consumer](../scripts/pki/check-asn1-schema.py)
checks all 14 cases through the unpacked direct dependency, including
729 three-node grammars against a separate derivation search, imported
and nested choices, a 256-level chain, exact limits and one-short failures.
Both Rust 1.90.0 and 1.100.1 passed on [five hosted platforms](../assurance/asn1-schema/v0.36.0-platforms.tsv)
including the Windows MSVC guest. Both compiled the library for
`thumbv7em-none-eabi` (compile only). No façade route exists to test.

The workspace lock differs from v0.35.3 only in the façade version and
the dependency-free model entry. The existing Poly1305 native record
retains its historical scope under that exact input change. No new
cryptographic qualification or X.690 campaign is claimed.

The separate historical metadata diagnostic still expects a legacy-hash
fixture in push CI, as [documented at v0.35.3](RELEASE_NOTES_0.35.3.md).
This milestone neither restores that job nor counts the diagnostic as passed.

## Handoff

The [scoped checks](../docs/release/scoped-release.md) include package
isolation, profile and requirement validation. This candidate is not a
review disposition or tag authorization. Values and presence, constraints,
object binding and codec projections follow in v0.36.1–4. The next planned
public checkpoint is v0.40.7.
