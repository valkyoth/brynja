# DER foundation: what a successful read establishes

The [universal-tag table](consumer/src/universal-tags.md) separates the
current reader from the milestone responsible for each encode/decode pair.
It is a test input: the package runner checks every row in order against
the public API, and checks that deleting a reserved row or promoting NULL
to an implemented primitive fails the comparison. The table does not
authorize a writer, key decoder or certificate validator.

## Rules without a unique universal tag

| Rule (X.690) | Today | Owner of remaining work |
| --- | --- | --- |
| Framing (8.1; 10.1) | Four tag classes, minimal high tags and definite lengths; original identifier, length and contents remain available together. Reader can traverse multiple roots. | 0.34.1: checked size and transactional write. Callers requiring one root must also check end of input. |
| Primitive and constructed string forms (10.2) | The admitted primitive readers check form and contents. Framing alone does neither type selection nor repertoire validation. | 0.34.2–3: paired basic and extended string codecs; 0.34.4: structured CHARACTER STRING. |
| SEQUENCE / SEQUENCE OF, SET / SET OF (8.9–8.12; 10.3; 11.6) | Container framing, strictly increasing direct tags for SET, padded encoded-octet order for SET OF. The shared tag cannot identify a schema. | 0.34.4: component and element schemas, exact membership and ordering in both directions. |
| CHOICE, implicit and explicit tagging, open types (8.13–8.15) | Application/context/private tags can be framed. No inferred schema, selected alternative or implicit universal value. | 0.34.4: schema-directed dispatch, tagging and open-type bindings. |
| OPTIONAL and DEFAULT (8.9, 8.11; 11.5) | Framing cannot establish whether a missing field is allowed or an encoded field equals its default. | 0.34.4: enforce presence, defaults and omission when encoding. |
| Type-specific canonical restrictions (11.1–11.4; 11.7–11.9) | Only the primitives marked in the inventory are recognized, subject to their existing bounds (e.g. OID subidentifiers fit in `u64`). | 0.34.2–3: independent positive and negative fixtures per type; other character registers or repertoires require their own authority. |

The **public borrowed-input** profile is the only one implemented. Read the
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
