# Standards Evidence

Status: reviewed source closure plus v0.24.5 cross-authority lifecycle monitor

This directory is Brynja's machine-readable inventory of the authorities that
govern planned implementation work. It does not claim that any protocol or
primitive is implemented.

## Local-first release observation

Run `python3 scripts/standards/prepare-authority-cache.py` to copy the reviewed
local PDF, RFC and IANA sources into `references/local/authority-cache`. That
directory is ignored by Git; only its public source identities and reviewed
hashes are tracked. Existing committed RFC/IANA test fixtures are retained.
Preparation verifies every byte against the register and refuses corrupt existing
entries instead of overwriting them. Missing source PDFs must first be obtained
using the existing local-reference process and verified against `LOCAL_SHA256SUMS`.

The release gate uses `observe-authority-lifecycle.py --allow-verified-local`.
It still compares online bytes with the pinned document and checks lifecycle
metadata. HTTP 408/429/5xx, connection failures, DNS failures and timeouts may use
an already verified local document. The artifact then explicitly reports
`PASS WITH VERIFIED LOCAL DOCUMENTS` and lists each unavailable authority with
`remote_freshness: unverified`. This is not proof that upstream is unchanged.

Changed content, HTTP 404/410 and other non-outage errors, TLS failures, redirects,
malformed responses, corrupt/missing local documents and unresolved reviews remain
blocking. Metadata-channel failures are not substituted with document content.
Offline results cannot write live freshness receipts; existing freshness-age
rules are unchanged. The scheduled monitor does not opt into offline fallback.
No document/hash is updated automatically and no cryptographic gate is skipped.

## Artifacts

- `source-policy.toml` is the reviewed human-authored mapping from each locked
  source to lifecycle, domain, milestone, registry, closure exception, and
  admission blocker. It also contains independently reviewed hashes for the
  canonical RFC-index projection, canonical official errata fields, and every
  exact IANA XML snapshot.
- `source-ledger.json` is generated deterministically from that policy, the
  locked RFC and local-source manifests, official metadata snapshots, and
  reviewed errata decisions.
- `authority-lifecycle-policy.toml`, `authority-lifecycle.json`,
  `authority-reviews.json`, `authority-freshness.json`, and
  `snapshots/authority-landings.json` bind every locked authority to its
  official publication identity, immutable content, separate upstream and
  Brynja state, reviewed impact, exact dependent work, retained drift, and
  latest successful live observation. The schema-2 review file is also the
  append-only content-identified observation archive: a review cannot refer to
  an unknown observation or omit its affected requirements, symbols, or
  evidence. Security-changing reviews require a real observation-bound roadmap
  milestone, concrete committed evidence, and the matching committed
  `PASS`/`PASS` exceptional pentest report.
- `ERRATA.json` records all errata returned for every locked RFC. Verified
  errata are implementation inputs, reported and held errata remain tracked
  without altering requirements, and rejected errata are non-applicable.
- `snapshots/rfc-index.json` is the minimal RFC Editor index projection for the
  104 locked RFCs. It preserves status and update/obsolescence relationships.
- `snapshots/iana/*.xml` are exact official IANA registry snapshots.
- `SHA256SUMS` locks every generated upstream evidence artifact. The ledger is
  excluded because it is reproduced and compared directly.
- `surface-policy.json` is the reviewed classification policy bound to the
  exact source-ledger hash. It records explicit semantic decisions, complete
  collection defaults, registry-specific rules, and exact entry overrides.
- `transport-surfaces/*.toml` adds one reviewed semantic surface for each of
  the 64 TLS, hardened TLS 1.2, QUIC-TLS, DTLS 1.2, and DTLS 1.3
  implementation milestones without changing registry classifications.
- `protocol-surfaces.json` deterministically classifies every semantic
  decision, nested registry, and individual record in all eight pinned IANA
  collections with its disposition, source, owner, code target, test target,
  and rationale. Transport rows additionally carry their stable requirement
  identifiers.
- `protocol-surface-coverage.md` is the generated human-readable count and
  domain summary. It is never edited independently of the JSON register.
- `../requirements/` binds stable requirements to this exact ledger and
  surface register and generates lifecycle, traceability, domain, and coverage
  evidence. v0.3.3 completes cryptography, encoding, PKIX, OCSP, and CT;
  v0.3.4 completes TLS, DTLS, and QUIC-TLS; v0.3.5 closes optional, legacy,
  operational, entropy, HPKE, ECH, ML-KEM, and residual population.

The RFC and local NIST/ITU checksum manifests are trust pins, not outputs of a
fetch. Their lock scripts validate existing pins and deliberately cannot
compute or replace them. The standards-policy pins are likewise established
before a refresh. The current standards pins are anchored to signed v0.3.2
commit `00b1180a9014b7e69986e8ddd29d46e85a20aa2f` and were independently
reverified over TLS using addresses obtained from Google DNS-over-HTTPS,
independently of every later `--write`.

NIST, ITU, and RISC-V PDFs remain local-only and are not required in a clean clone. The ledger
always validates their complete allowlist and hash manifest. When any expected
PDF is present, the entire cache must be present and every byte is checked.
Set `VERIFY_LOCAL_REFERENCE_FILES=1` to require the cache explicitly.

The lifecycle `current` is implicit. Explicit classes are:

- `compatibility`: obsolete text needed to implement a currently permitted
  compatibility profile, but unable to override current authority;
- `legacy`: insecure historical protocol authority confined to an independent
  legacy release line;
- `exclusion`: a source retained to make a deliberate rejection enforceable;
- `caller-owned`: a source defining behavior outside Brynja's ownership; and
- `evidence`: test vectors or supporting evidence rather than implementation
  authority.

## Offline Verification

Normal builds and tests never access the network:

```bash
python3 scripts/standards/check-standards-ledger.py
python3 scripts/standards/test-standards-ledger.py
python3 scripts/standards/check-authority-lifecycle.py
python3 scripts/standards/test-authority-lifecycle.py
python3 scripts/standards/check-protocol-surfaces.py
python3 scripts/standards/test-protocol-surfaces.py
python3 scripts/standards/test-surface-security.py
python3 scripts/standards/check-requirements.py
python3 scripts/standards/test-requirements.py
python3 scripts/standards/test-requirement-domains.py
python3 scripts/standards/test-requirement-transports.py
python3 scripts/standards/test-requirement-lifecycles.py
python3 scripts/standards/test-requirement-sections.py
python3 scripts/standards/test-requirement-history.py
python3 scripts/standards/test-requirement-residuals.py
python3 scripts/cryptography/check-api-profiles.py
python3 scripts/cryptography/test-api-profiles.py
python3 scripts/release/check-acceptance-metadata.py
python3 scripts/release/test-acceptance-metadata.py
```

The checker fails on non-HTTPS or unallowlisted URLs, redirects outside the
allowlist, missing or mismatched pins, missing or extra sources, hashes,
domains, milestones, registries, errata decisions, lifecycle conflicts,
obsolete-as-current authority, unclosed RFC relationships, relaxed hybrid
admission, or a stale generated ledger. XML and HTTP response limits plus
DTD/entity rejection bound compromised-upstream parsing. Broken fixtures prove
these failure paths.

The surface checker additionally fails on a changed source-ledger hash,
missing or duplicate collection, registry, record, decision, or identifier,
unknown disposition, source, milestone, or target, overlapping registry
rules, unmatched or duplicated overrides, any premature `implemented` claim,
or stale generated JSON or Markdown. All 4,127 individual IANA records, 195
nested registries, and 129 semantic decisions are represented; `future-work`
does not claim implementation. An `implemented` disposition is admitted only
when current code, tests, and requirement evidence support that exact surface.

The requirement checker additionally fails on changed ledger or surface hashes,
invalid RFC sections or anchors, obsolete-as-current sources, unknown or
duplicate stable identifiers, illegal lifecycle transitions, absent owners or
targets, premature test or evidence claims, weakened SHOULD decisions, broken
bidirectional mappings, repository-escaping targets, released-ID removal,
incorrect revisions, unrelated decision links, lifecycle/disposition or owner
conflicts, protocol use of global mappings, released-scope changes, or stale
generated artifacts. Its 12 foundation requirements exercise all eight
lifecycle states; 35 domain requirements cover all 56 assigned cryptography,
encoding, PKIX, OCSP, and CT authorities plus 3,325 current selected surfaces; 71
transport requirements cover 40 authorities, 550 normative sections, 64
implementation milestones, and 485 TLS, DTLS, and QUIC surfaces. Fifty-one
residual requirements cover 33 authorities, 182 reviewed normative sections,
and all 792 formerly uncovered surfaces. The residual section policy
contains 165 exact mappings and 17 explicit exclusions, producing complete
closure across all 130 sources and 4,456 surfaces.
Governance-tool evidence is not protocol implementation evidence.
Reviewed-global mappings are governance-only. The private-use extension pilot
is explicitly caller-owned rather than inherited future work.

## Reviewed Refresh

On 2026-11-30 the v0.33.0 review found six status changes among 318 RFC
errata, with no additions or removals. The affected PKIX consumers are
planned; the shipped PKI crate decodes DER and ASN.1 values but does not
validate certificate paths or implement these PKIX modules.

| RFC Editor decision | Consequence for Brynja |
| --- | --- |
| RFC 5280 [9259](https://errata.rfc-editor.org/eid9259/) verified | The future path validator must fail if it cannot process the required extensions of the final certificate; include an end-entity unknown-critical-extension rejection test. |
| RFC 5912 [2649](https://errata.rfc-editor.org/eid2649/) rejected; [9255](https://errata.rfc-editor.org/eid9255/) verified | Use module OID `1.3.6.1.5.5.7.0.49` for the v1 attribute-certificate module, not the rejected `1.2` arc. This is a module identifier, not a change to the generic DER OID decoder. |
| RFC 9549 [9230](https://errata.rfc-editor.org/eid9230/) verified | The example character is U+265A. The editor questions the accompanying encoding example; do not treat it as a new IDNA acceptance rule or test oracle. |
| RFC 5958 [5962](https://errata.rfc-editor.org/eid5962/) and RFC 9618 [9260](https://errata.rfc-editor.org/eid9260/) held for document update | Track the proposed ASN.1 object-set class correction and policy-mapping cross-reference, respectively; neither proposal changes normative behavior under the existing policy. |

On 2026-11-24 the v0.29.0 review accepted one new IANA SMI Numbers record:
value 26, Document Binding Type, referencing draft-ietf-lamps-one-signature-certs-04.
The only other XML change was the collection date. The official HTTPS download
and a Google DNS-over-HTTPS cross-check matched SHA-256
`9cedb6b025adb7fe96bafe952cce445c5cc437aa000ca4cd56de9d8ff149dda7`.
This records PKIX namespace metadata; it does not admit the draft or change AES-GCM.

The [2026-11-23 review](review-2026-11-23.md) records the six IANA and seven
RFC errata changes reviewed during v0.28.2. The refresh updates requirements
metadata without changing GHASH or enabling new protocols.

The owner-authorized 2026-09-28 v0.24.49 refresh changes only TLS ML-DSA
reference metadata and adds S/MIME module identifier 91. The three ML-DSA
entries remain future work, and `id-mod-composite-mlkem-cms-2026` remains a
caller-owned identifier under the existing SMI rule. Both RFC-shaped references
are still typed as drafts by IANA; neither is admitted as final normative
authority or implemented behavior. The official XML digests were reproduced
using a separate DNS-over-HTTPS resolver and direct TLS retrieval, and the
entries were cross-checked against official IANA HTML. Six other registries,
the RFC index projection and the complete errata set were unchanged. Seven
requirement revisions change only their pinned source metadata. The complete
live authority observation passed with zero new observations on 2026-09-28;
its SHA-256 is
`84e303ebbad5ce39e3dfd6daf120035adbd448ed96468cac8d3e927014f8de9e`.
No implementation, admission rule, or release-gate policy changed.

Refreshing evidence is an explicit networked maintenance operation:

```bash
scripts/standards/update-standards-snapshots.py --check
scripts/standards/update-standards-snapshots.py --write
python3 scripts/standards/check-standards-ledger.py --write
python3 scripts/standards/observe-authority-lifecycle.py \
  --artifact /tmp/brynja-authority-observation.json
```

`--check` is part of the release gate and fails when an official RFC index,
errata result, or IANA registry differs. `--write` does not make upstream drift
acceptable and cannot replace a pin. For legitimate drift, first retrieve and
review the new digest through a separate resolver, network egress, or signed
upstream channel; manually update the policy pin and its provenance; then run
`--write`, review the semantic and byte diff, regenerate the ledger, pass all
tests, and commit the pin plus evidence together. The same pin-first process
applies to new RFC, NIST, and ITU source bytes.

A refreshed ledger also invalidates downstream bindings. Complete the refresh
in dependency order:

1. Review and update the ledger hash in `surface-policy.json` and every
   `transport-surfaces/*.toml`, then run
   `python3 scripts/standards/check-protocol-surfaces.py --write`.
2. Review and update ledger and surface-register bindings in the requirement
   policies. Increment the revisions of requirements whose pinned sources
   changed, without changing their scope merely to accept new metadata.
3. Run `python3 scripts/standards/check-requirements.py --write` and review all
   generated source, classification, and requirement diffs.
4. Review and update the surface-register binding in
   `security/cryptographic-api-profile-policy.toml`, then run
   `python3 scripts/cryptography/check-api-profiles.py --write`. Confirm that
   capability and secret-owner semantics change only when explicitly reviewed.
   Refresh the affected combined-acceptance hash pin after reviewing this diff.
5. Run every offline check above and recheck downstream acceptance metadata.
   Commit the complete chain together with the reviewed upstream evidence.

If the online preflight discovers drift late in a release sweep, earlier
standards checks do not cover the refreshed artifacts: rerun this complete
metadata chain before reporting completion. Metadata-only repairs do not by
themselves require repeating unchanged cryptographic or native campaigns.

An RFC errata HTTP 200 response is valid only when it contains recognized
errata records or exactly one official `No matching errata found.` marker.
Maintenance, login, WAF, incomplete, duplicate-empty, and contradictory pages
are malformed evidence and block the observation instead of representing an
empty result.

The 2026-08-01 reviewed refresh accepted the official 2026-07-31 IANA DNS
Parameters snapshot. Its three new registries and seventeen new entries are
explicitly caller-owned by v0.140.0. Provisional Structured DNS Error draft
references in that registry are evidence of registry state, not admitted
implementation authority.

The 2026-08-09 reviewed refresh accepted one new provisional `snifq/1` ALPN
entry as caller-owned v0.130.0 registry state and three DNS reference-only
updates from drafts to RFC 10029 and RFC 10023. It adds no executable behavior,
does not admit the referenced drafts or RFCs into Brynja protocol scope, and
advances affected immutable requirement revisions.

The 2026-08-11 reviewed refresh locks final Standards Track RFC 10024 and the
matching final IANA assignments for X25519MLKEM768, SecP256r1MLKEM768, and
SecP384r1MLKEM1024. RFC 10024 has no reported errata, and the IANA delta adds
no new value. The former admission blocker remains recorded as `resolved`;
implementation stays planned only for milestone `0.120.0`, and drafts and
private code points remain forbidden.

The later 2026-08-11 reviewed TLS ExtensionType refresh records certificate
type value 4 as C509 Certificate and moves the unassigned range start to 5.
The registry's provisional `draft-ietf-cose-cbor-encoded-cert-20` reference is
not admitted as normative authority; the surface remains future work behind
the existing certificate-type decision boundary and admits no runtime code.

The 2026-08-17 reviewed RFC errata refresh adds verified editorial RFC 9954
erratum 9136. It corrects two references to the TLS 1.3 `KeyShare` section from
4.2.8 to 4.3.8, changes no normative hybrid-key-exchange behavior, remains an
explicit input for planned v0.117.0, and admits no runtime code at this
refresh.

The 2026-08-28 reviewed SMI Numbers refresh advances two existing MAC-address
object references from a draft to final RFC 10031 and adds
`id-rdna-c509Name` value 2 under the existing PKIX relative-distinguished-name
registry with a provisional `draft-ietf-cose-cbor-encoded-cert-20` reference.
The matching DNS Parameters refresh adds provisional UNECE and ISO RR types,
the RFC 8460 `_tls` underscored TXT name, a temporary provisional DELEG
parameter, and schema-only NOTIFY mnemonic normalization. Existing v0.48.0
PKIX/OCSP ownership and caller-owned v0.140.0 DNS disposition remain
unchanged. This evidence refresh admits neither new normative authority nor
runtime code.

The same 2026-08-28 refresh records reported technical RFC 3986 erratum 9147.
Because it is not verified, it remains `track-not-applied` and cannot change
requirements or implementation behavior unless its official status and
security impact are reviewed again at an owning milestone.

The 2026-08-29 release reconciliation accepts the official DNS Parameters
snapshot dated 2026-08-28. It adds the `_nnu-verification` TXT entry to the
Underscored and Globally Scoped DNS Node Names registry with its exact
specification URI. The entry remains caller-owned by v0.140.0, increases the
surface register to 4,456 entries, and admits no normative authority, runtime
code, or SHA-3 behavior.

Final FIPS 203, SP 800-227, SP 800-90B, and SP 800-90C are checksum-pinned
local-only authorities. Their publication pages, planning notes, errata, and
CMVP applicability remain mutable and must be refreshed at their dependent
milestones without silently replacing the reviewed baseline.

Final SP 800-185 is likewise checksum-pinned locally for the complete pre-1.0
cSHAKE, KMAC, TupleHash, and ParallelHash chain. Its 2025 revision announcement
is recorded as mutable authority, not as normative replacement text. The
v0.24.5 lifecycle monitor extends the present RFC/errata/IANA drift check to
official publication landing pages and documents. It reports
upstream status independently from Brynja disposition: withdrawal or
supersession triggers human impact review and a corrective milestone, but can
never automatically move an implementation to legacy, keep it modern, or
authorize changed code.

The first strict 2026-08-31 lifecycle observation detected newly reported RFC
9846 editorial erratum 9157. Human review retained its capitalization fix as
unverified and track-not-applied, refreshed the exact evidence and all 31
affected requirement revisions, and the final complete observation returned
`PASS` with zero new or unresolved drift. The v0.24.11 live gate later detected
reported technical RFC 9846 erratum 9161. Human review retained its distinction
between presentation syntax and the existing conforming sender requirement as
unverified and track-not-applied because it changes no wire rule or sender
behavior. The refreshed 2026-09-03 observation returned `PASS` with zero new or
unresolved drift. The weekly/manual workflow and
pre-tag gate preserve bounded JSON artifacts outside the repository. They
never use `--write-freshness`, never replace trust pins, and cannot modify the
checkout. The tag gate creates its artifact exclusively inside a private
unpredictable directory; pre-existing files and symlinks are rejected. A fresh
successful run cannot erase an older committed unresolved observation. The
append-only check requires complete Git history and compares the current
archive with every reachable schema-2 version, so an intervening deletion
cannot be hidden by a later unrelated commit. The scheduled checkout fetches
full history explicitly. The
release-only age gate requires a recent committed PASS receipt, while ordinary
offline builds
remain deterministic and independent of wall-clock time.
