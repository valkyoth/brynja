# v0.34.5 — Hardened DER secret-output ownership

Internal, unpublished milestone. Select `secret-output` directly on
`brynja-encoding-der`. Its default public profile still resolves without
dependencies. The new feature activates only the first-party `brynja-core`.
Neither PKI nor the façade selects it. No private-key container, secret
decoder, new ASN.1 rule or certification is included.

## What the writer owns

| Phase | Storage and contract |
| --- | --- |
| Admission | `schema::secret::Destination::new` takes an exclusive nonempty slice, clearing its entire previous contents immediately. Dropping the destination cancels the write. |
| Input | Primitive contents borrow an existing `OwnedSecretRegion`. Empty contents, an already typed CHOICE alternative, and lists of typed private children or public documents have separate input forms. The caller retains the source owners. |
| Size and sorting | The common writer uses a public definite-length header. Its private ordering array holds only references, indices, tags and omission flags; sorting never copies payloads. DEFAULT omission and SET OF order can reveal information. |
| Nesting | Use one guarded owner per completed subtree. Each call bounds stack depth and node capacity independently. The final traversal uses private slots containing metadata and references, never caller-visible public nodes. No recursive writer or heap allocation. |
| Staging | The destination itself is the only byte staging area. Core initialization writes fragments sequentially. Incomplete writes never acquire readable ownership. Validation takes place while the completed core owner is still private. |
| Success | Only a successful schema walk releases `Encoded`. Borrow it as a child, or consume it with `into_region` to transfer the clearing obligation without copying. No public writer, formatting, cloning or automatic byte conversion on this owner. |
| Failure and replacement | A short slice, excess capacity, late schema error or exhausted budget clears the entire designated region. Replacement drops the old owner. Recoverable unwinding drops both partial and complete guards, including when a neighboring destructor unwinds. Ordinary public output remains unchanged on error. |

Use canonical binary leaves: BOOLEAN, INTEGER, ENUMERATED, BIT STRING,
OCTET STRING, NULL, OBJECT IDENTIFIER and RELATIVE-OID. Named bits and
enumeration constraints apply. Each selected leaf is checked **before**
codec dispatch, even under CHOICE and implicit tags. A public child inside
a private output must follow the same list: a public text or time document
does not opt the private writer into those codecs. Additional primitive
codecs require their own temporary-storage review.

Use this writer only if descriptors, tags, sizes, shape, validation outcomes
and comparison behavior can be public. That includes DEFAULT equality and
omission, SET OF ordering and common-prefix lengths. Clearing the destination
does not make those comparisons constant-time. The contract excludes caller copies,
registers, compiler spills, OS memory, forgotten owners and process abort.

## Evidence and limits

- [Package replay](../assurance/der-foundation/README.md): Rust 1.90.0 and
  1.100.1, 273 default and 284 opt-in library tests, three reader contracts,
  doctests including compile failures, 21 public and two extra private
  consumer cases, both compatibility corpora and Cortex-M builds.
- [Platform record](../assurance/der-foundation/v0.34.5-platforms.tsv):
  50 optimized executables on both compilers across Linux x86-64, ARM64
  and RV64, Apple Silicon and Windows x64 MSVC on a host-CPU KVM guest
  with VBS and Memory Integrity running. The 20 Linux ARM64 and RV64
  binaries also passed under QEMU user mode with matching hashes. The
  subsequent Rust changes cover documentation and tests only. The six
  added writer tests ran on both local compiler endpoints, not as a new
  native platform matrix.
- [Separate ownership fixture](../assurance/der-foundation/ownership/src/lib.rs):
  tests core ownership and explicit fixed-size `brynja-sanitization` handoff.
  The adapter creates a second independent owner; it never replaces core clearing.
- [Generated-code screen](../scripts/pki/check-der-cleanup.py): both compilers,
  Linux x86-64, ARM64 musl and RV64, macOS ARM64, Windows x64 MSVC and
  Cortex-M. Checks MIR completion and drops, LLVM cleanup calls and volatile
  zero stores with a compiler fence, plus assembly calls and byte stores.
  Six negative controls per build. Partial and completed guards are checked
  separately on normal paths and, on unwinding targets, cleanup paths.
  These are structural checks on the
  optimized fixture, not a proof of every path or every downstream binary.
- Both the candidate gate and push CI run the archive replay, generated-code
  screen and both ownership fixture configurations. The [API register](../docs/cryptographic-api-profile-register.md)
  tracks the opt-in encoder separately from public encoding and decoding.

Scoped review and green GitHub checks are required before tagging.
Full DER acceptance remains separate at v0.34.6, including the unresolved
JIS C 6225 CEX command and operand table.
