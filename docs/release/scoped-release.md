# Scoped releases from v0.25.3

Evidence collection and release authorization are separate responsibilities.
The [component completion rule](../assurance/component-completion.md) is the
default: implement, verify the finite agreed scope, record, close, move on.

## Publication sequence

The [v0.35.3 checkpoint](../../release-notes/RELEASE_NOTES_0.35.3.md) is
**public**. The baseline for the [25 included milestones](../../release-crates.toml)
is v0.30.6, the last public tag. The separate v0.35.2 baseline below is
only for verifying the original X.690 results.

1. Implement the component and its necessary integrations, with their agreed
   checks. Resolve known blocking findings.
2. Commit the candidate, obtain its scoped pentest/retest disposition, then
   commit only the accurate approval report with its `Reviewed-Commit` identity.
3. Run the finite final release checks for that candidate.
4. Push the candidate and wait for its GitHub checks, including CodeQL, to pass.
5. Create the signed release tag and publish that same clean candidate.

Only [public checkpoints](../../scripts/release/checkpoints.toml) and
explicitly authorized exceptional releases select crates.io uploads.
An internal milestone can have its own review record and signed tag without
publishing any package. The scoped final gate requires the versioned approval
record; ordinary push CI does not.

The [v0.35.2](../RELEASE_PLAN.md#v0352---complete-standalone-cer-and-joint-x690-acceptance)
internal tag closed the old X.690 deferral, including the bounded BER check.
The [v0.35.3-only verifier](../../scripts/release/x690_checkpoint.py) checks
the original records against that exact signed tag and requires matching
crate sources, dependency closure, build settings and test inputs. It allows
README edits outside compiled inputs and only the planned, unrelated version
bumps in the workspace manifest and lock. A mismatch blocks reuse. These are
the original results, not new runs, and the original local records are needed.

For the v0.35.3 registry rehearsal, populate the pinned sparse cache once,
then run the offline check from a clean checkout. Neither command uploads:

```sh
cargo +1.100.1 fetch --locked --manifest-path assurance/registry-checkpoint/Cargo.toml
python3 scripts/release/check-registry-consumer.py
```

This stages [the selected archives](../CRATE_VERSION_MATRIX.md) and uses the
exact published bytes for the seven retained packages and `sanitization`. It
checks both Rust endpoints outside the workspace without path overrides.
Registry availability, ownership, approval and signing are separate checks.

If GitHub finds a problem, fix and test that problem, update any affected review
disposition, push again and wait for green. Do not automatically repeat completed
component campaigns or the entire final gate. A substantive change still needs
its affected checks and review. Never treat a previous commit's green status as
the new commit's status.

### Review binding from v0.27.1

A PASS disposition must contain exactly one `Reviewed-Commit: <full 40-digit
commit ID>` identifying an available ancestor of the release candidate. The
candidate tree must match that reviewed commit everywhere except its own
`security/pentest/vVERSION.md` file. Code, assurance, CI, documentation, evidence,
file-mode and type changes after review require an updated scoped disposition;
the gate does not guess which edits are harmless. Complete and commit these
changes before the review, then add only the versioned approval record.

This is a two-commit workflow, not a requirement to retest every cryptographic
primitive: review the intervening delta and run its affected tests. If final
contents are restored exactly to the reviewed tree, intermediate changes do
not invalidate that content identity. Legacy reports through v0.27.0 retain
their historical format; newer PASS records cannot omit the binding.
`RETEST REQUIRED` may be inspected with `--allow-pending`, but never authorizes
the final gate or publication. CI may still run without a PASS record.

The binding prevents accidental reuse of stale approval. It does not authenticate
the reviewer: a party allowed to rewrite both code and approval can still forge
the record. Owner review, repository permissions and signed release identity
remain separate controls. Approved-reviewer key infrastructure is not claimed.

## The finite gate

The explicit list is `scripts/release/final-checks.toml`. Its version and scope
must match the intended release. Review the list at the start of component work;
do not grow it after completion merely to add confidence. It is a list of existing
commands and their limits, not another evidence framework.

```sh
scripts/tag_gate.sh v0.35.3 --list
scripts/tag_gate.sh v0.35.3
scripts/tag_gate.sh v0.35.3 --check release-regressions
```

`--list` executes nothing. The full finite list requires a clean committed
candidate and a committed PASS pentest/retest with no open findings. It stops
on failure. `--check` executes only a named correction check; it does not claim
the whole list ran again. Retain the earlier successful output and record the
final disposition in the release notes. There is no new automated receipt chain.
An error selecting the current flow stops immediately; it never falls back to
the historical gate or requests a larger verification campaign.

### v0.35.3 checks

The [finite list](../../scripts/release/final-checks.toml) contains 70 checks.
`python3 scripts/release/scoped_release.py --ci --list` shows the 48 selected
for the main CI job. Other jobs cover consumer builds, dependency policy,
release controls and CodeQL. Green CI alone does not run the full gate.

The full list also checks the original X.690 records, runs packaged HKDF
consumers and README examples, and rehearses installation from the selected
archives and pinned registry baseline. Prepare the local records and cache
as described above. Rehearsal does not publish or grant approval.
See the [version matrix](../CRATE_VERSION_MATRIX.md) for the upload order,
retained dependencies and private packages. The [v0.26.0 notes](../../release-notes/RELEASE_NOTES_0.26.0.md)
describe the earlier internal HKDF milestone, not this checkpoint.

## Publication does not run the gate again

```sh
python3 scripts/release/release_crates.py --version 0.35.3
```

Publishing is an owner-authorized operation after the sequence above. The owner
is responsible for the recorded final-gate completion; the publisher does not
manufacture or require a new proof receipt. It retains package-order/version,
clean-tree and signed-tag identity guards, reads the committed pentest disposition,
and checks existing GitHub results for the exact commit. These are handoff guards,
not new test executions. The publisher does not launch the gate, tests, audits,
Miri, Kani, sanitizers, compiler matrices or evidence refreshes.

Cargo publishes with `--no-verify --locked` after this handoff: no redundant
package compilation at upload time. Packaging, registry communication and
dependency indexing are still necessary upload operations.

**Interrupted upload? Rerun the same publisher command from the same signed
release checkout.** No local progress file or `--start-at` is needed. For a
read-only inventory first, run:

```sh
python3 scripts/release/release_crates.py --status
```

Before sending anything, the publisher checks the exact planned versions on
crates.io. It skips active versions with the project's full owner set; a
yanked version, unexpected owner, occupied first-publication name or failed
lookup is not permission to upload. If a newly created crate still has only
its uploader as owner, reconcile its project owners before resuming. Manual
`--start-at NAME` still works but refuses to jump over a missing prerequisite.
On resume the publisher also rebuilds each existing package archive from
the clean signed checkout with locked Cargo in a fresh target directory and
requires its SHA-256 to match the sparse index. All initially active entries
are checked before the first upload. A version discovered during a rate-limit
wait is checked before continuing. A mismatch stops publication; check the
checkout, Cargo version and packaging inputs rather than overriding it.
`--status` only reports registry presence/ownership; it does not build or
approve the archive bytes.

Uploads stay in dependency order, façade last. The publisher waits two minutes
between uploads, and at least eleven minutes between two first publications,
even if updates occur in between. Recent registry timestamps count on restart.
This deliberately doesn't spend the account's advertised burst allowance.
See [crates.io's rate limits](https://crates.io/docs/rate-limits). For an
explicit upload HTTP 429 it waits at least the registry's reported retry time
and checks the version again before resubmitting (at most three retries).
It stops on ambiguous Cargo failures or a wait over one hour; rerun later.
The Cargo sparse index is checked automatically; no Enter prompts between
packages. `--dry-run` prints the plan without querying crates.io or waiting.

Cargo's `ignoring test … is not included in the published package` notice
is expected **for standalone integration tests under `tests/` in lean packages**. Those archives
deliberately include the library sources (including in-source unit tests),
licenses and README, not the repository's integration suites or test vectors.
Use the matching Git tag to rerun those suites. Do not disable test discovery
in the workspace or suppress Cargo diagnostics to silence this notice.
A missing library source, build input or required metadata is a different
issue: the package-content checks must still pass.
Some archives deliberately retain selected tests: `brynja-crypto`,
`brynja-legacy-hkdf`, `brynja-mac-poly1305`, and the four encoding crates.
Their [package rules](../../scripts/repository/package_contents.py) check
the expected files separately.

Old evidence options/validators remain available for explicitly inspecting
historical records; they are not current publication prerequisites. Missing or
outdated optional tracker rows do not block unrelated releases. Evidence remains
honest about source, platform, date and limitations; this is not certification
or an authenticated runner-attestation system.

Legacy `--detached-receipts` and `--native-review-sha256` arguments are ignored
with a warning on the modern publication path. Even a missing old receipt file
cannot start or block publication checks. Only explicit `--evidence-check`
invokes the historical diagnostic; it is not a publication step.

## Historical transition at v0.25.3

At v0.25.3 the owner accepted the existing tested data as recorded, including
unmapped historical status. This was not a claim of new executions or a
standing waiver for later releases.

The transition introduced the standalone runner, finite CI selection,
gate/publication handoff and v0.25.3 publication metadata. The 27 portable, 48 sanitizer, 4,933 Miri,
nine Kani, 350 compiler compatibility and 320 component fixture/script runnable
registrations are separate from the complete browseable inventory. All assessment
bindings are migrated; helpers and retired history are references, not unfinished
work. One hundred twelve owner-approved manual diagnostics retain their commands
and history without becoming component obligations. Registration completion does
not mean every check was executed or historical inputs were mapped. The historical
index preserves the old dashboard records without fabricating current passes;
see [migration details](../assurance/brynja-verify.md#files-and-history).

Routine pushes run the explicit `ci_checks` subset plus the existing independent
dependency audit and CodeQL checks. The former native/compiler jobs are retained
in the manually started `qualification.yml` workflow, with an explicit lane
selection. Dedicated SHA-512 qualification is also manually started. Neither
workflow is triggered just by a version bump or unrelated source change.
`scripts/checks.sh --full-catalog` remains an explicitly requested historical
catalog run, not the routine default.

The [v0.25.3 review](../../security/pentest/v0.25.3.md) and
[final-gate record](../../release-notes/RELEASE_NOTES_0.25.3.md#final-gate--pass-2026-11-01)
document that release only. They do not authorize any later candidate.
