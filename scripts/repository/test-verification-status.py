#!/usr/bin/env python3
"""Broken-fixture tests for the README independent-review status checker."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("check-verification-status.py")
SPEC = importlib.util.spec_from_file_location("verification_status", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load verification-status checker")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

ROW = "| `example` | Example protocol | ❌ Not verified |"
BASE = f"""# example

## Cryptography Verification Status

No protocol code has been independently reviewed. This component only moves
from ❌ to ✅ when a named independent reviewer signs off and evidence is
linked. Project tests, CI, Kani, Miri, fuzzing, and pentesting do not by
themselves constitute independent verification.

| Component | Protocol scope | Independently verified |
| --- | --- | --- |
{ROW}
"""
SUPPORT = """# support

## Cryptography Verification Status

This crate does not implement cryptographic or protocol code. Only a named
independent reviewer and linked review evidence can change status.
"""
ROOT = (
    BASE
    + "\nThese concrete public capabilities require a complete public API. "
    "Implemented does not mean independently verified. See component "
    "verification status.\n"
    + "\nFIPS validation is a separate official claim. Brynja has no FIPS 140-3 "
    "validation and no certificate-bound operational-environment claim.\n"
    + "\nImplementation completion does not authorize publication or imply platform qualification.\n"
)
IMPLEMENTED = (
    "| Example capability | ✅ Implemented | ❌ Not independently verified |"
)
FULLY_IMPLEMENTED = (
    "| Example family | ✅ Fully implemented | ❌ Not independently verified |"
)
OWNED_IMPLEMENTED = (
    "| Example capability | ✅ Implemented | `example-crate` | "
    "❌ Not independently verified |"
)
COMPONENT_COMPLETION = (
    "The combined v0.24.11 cross-family acceptance has passed. Both expanded "
    "families are therefore **Fully implemented**."
)


def must_fail(text: str, expected: str) -> None:
    try:
        MODULE.validate_document(Path("fixture.md"), text, (ROW,))
    except MODULE.VerificationStatusError as error:
        if expected not in str(error):
            raise AssertionError(f"unexpected failure: {error}") from error
    else:
        raise AssertionError(f"fixture unexpectedly passed: {expected}")


def legacy_root_rows() -> None:
    root = SCRIPT.resolve().parents[2]
    rows = [row for row in MODULE.ROOT_ROWS if '`brynja-legacy-hmac' in row or '`brynja-mac-hmac`' in row]
    assert len(rows) == 3
    for path in MODULE.ROOT_READMES:
        text = (root / path).read_text()
        MODULE.validate_document(path, text, MODULE.ROOT_ROWS)
        for row in rows:
            for replacement in ('', row.replace('✅ Fully implemented', '✅ Fully qualified').replace('✅ Implemented', '✅ Fully qualified'),
                                row.replace('❌ Not independently verified', '✅ Verified')):
                try:
                    MODULE.validate_document(path, text.replace(row, replacement), MODULE.ROOT_ROWS)
                except MODULE.VerificationStatusError:
                    pass
                else:
                    raise AssertionError('legacy HMAC omission/overclaim accepted')
        warning = 'Implementation completion does not authorize publication or imply platform qualification.'
        try:
            MODULE.validate_document(path, text.replace(warning, ''), MODULE.ROOT_ROWS)
        except MODULE.VerificationStatusError:
            pass
        else:
            raise AssertionError('implementation/qualification separation omitted')
    print('HMAC root tables reject 18 omission/qualification/review regressions and two missing boundary warnings')


def inventory_coverage() -> None:
    root = SCRIPT.resolve().parents[2]
    tests = [(path, MODULE.ROOT_ROWS, lambda p, t: MODULE.validate_document(p, t, MODULE.ROOT_ROWS))
             for path in MODULE.ROOT_READMES]
    tests.append((MODULE.COMPONENT_DOCUMENT, MODULE.COMPONENT_ROWS, MODULE.validate_component_document))
    for path, rows, validate in tests:
        text = (root / path).read_text()
        validate(path, text)
        for row in rows:
            for change in ("", row + "\n" + row):
                try:
                    validate(path, text.replace(row, change))
                except MODULE.VerificationStatusError:
                    continue
                raise AssertionError(f"removed or duplicate status accepted: {path} {row}")
    with patch.object(MODULE, "COMPONENT_ROWS", tuple(
            row for row in MODULE.COMPONENT_ROWS if "`brynja-encoding-cer`" not in row)):
        try:
            MODULE.check(root)
        except MODULE.VerificationStatusError as error:
            assert "each workspace crate once" in str(error)
        else:
            raise AssertionError("missing CER component inventory accepted")


def crate_tables() -> None:
    root = SCRIPT.resolve().parents[2]
    mutations = 0
    for name, rows in MODULE.CRATE_ROWS.items():
        path = Path(name)
        text = (root / path).read_text()
        MODULE.validate_crate_document(path, text)
        first = rows[0]
        cells = [cell.strip() for cell in first.strip("|").split("|")]
        for changed in (
            text.replace(MODULE.HEADING, "## Status"),
            text.replace(first, ""),
            text.replace(first, first + "\n" + first),
            text.replace(first, "| Invented capability | ✅ Fully implemented | ❌ No |"),
            text.replace(first, f"| {cells[0]} | ✅ Verified | {cells[-1]} |"),
            text.replace(first, f"| {cells[0]} | {cells[1]} | ✅ Verified |"),
            text.replace(first, f"| {cells[0]} | {cells[1]} | ✅ FIPS validated |"),
            text.replace(first, f"| {cells[0]} | {cells[1]} | ✅ Independently verified by CI — [tests](tests) |"),
            text.replace(first, first.replace(cells[1], "✅ Fully implemented"
                         if cells[1] != "✅ Fully implemented" else "🚧 In progress", 1)),
            text.replace("| Independently verified |", "| Internal tests |", 1),
        ):
            try:
                MODULE.validate_crate_document(path, changed)
            except MODULE.VerificationStatusError:
                mutations += 1
            else:
                raise AssertionError(f"unreviewed capability/status mutation accepted: {path}")
    # Exercise non-leading batch rows too: these additions must be admitted
    # explicitly, without permitting deletion or upgrading independent claims.
    for name in ("brynja-crypto-cpu", "brynja-crypto-cpu-std", "brynja-hash-sha3"):
        path = Path("crates") / name / "README.md"
        text = (root / path).read_text()
        row = next(row for row in MODULE.CRATE_ROWS[path.as_posix()]
                   if "Keccak four-state" in row or "SHA-3/SHAKE/cSHAKE" in row)
        for changed in (text.replace(row, ""),
                        text.replace(row, row.replace("❌ No", "✅ Independently verified"))):
            try:
                MODULE.validate_crate_document(path, changed)
            except MODULE.VerificationStatusError:
                mutations += 1
            else:
                raise AssertionError(f"batch capability drift accepted: {path}")
    for removed in MODULE.CRATE_ROWS:
        altered = dict(MODULE.CRATE_ROWS)
        del altered[removed]
        with patch.object(MODULE, "CRATE_ROWS", altered):
            try:
                MODULE.check(root)
            except MODULE.VerificationStatusError as error:
                assert "inventory" in str(error), error
            else:
                raise AssertionError(f"missing crate status inventory accepted: {removed}")
    print(f"Crate status tables reject {mutations} claim/table and {len(MODULE.CRATE_ROWS)} inventory regressions")


def hmac_status_rows() -> None:
    """Every new HMAC surface remains inventoried without implying review."""
    root = SCRIPT.resolve().parents[2]
    counts = {'brynja-mac-hmac': 14, 'brynja-strict': 1,
              'brynja-crypto-cpu-std': 4, 'brynja-crypto': 1}
    mutations = 0
    for crate, count in counts.items():
        path = Path('crates') / crate / 'README.md'
        text = (root / path).read_text()
        rows = [row for row in MODULE.CRATE_ROWS[path.as_posix()]
                if crate == 'brynja-mac-hmac' or 'HMAC' in row]
        assert len(rows) == count
        for row in rows:
            for changed in (text.replace(row, ''), text.replace(row, row + '\n' + row),
                            text.replace(row, row.rsplit('|', 2)[0] + '| ✅ Independently verified |')):
                try:
                    MODULE.validate_crate_document(path, changed)
                except MODULE.VerificationStatusError:
                    mutations += 1
                else:
                    raise AssertionError(f'HMAC capability/review drift accepted: {path}')
    assert mutations == 60
    print('HMAC capability rows reject 60 omissions, duplicates and review promotions')


def windows_simd_status_rows() -> None:
    """The three shipped SIMD APIs must stay visible without promoting evidence."""
    root = SCRIPT.resolve().parents[2]
    mutations = 0
    for crate in ('brynja-strict', 'brynja-crypto-cpu-std'):
        path = Path('crates') / crate / 'README.md'
        text = (root / path).read_text()
        rows = MODULE.CRATE_ROWS[path.as_posix()]
        for capability in ('eight-message SHA-224/256 SIMD',
                           'four-message SHA-512-family SIMD',
                           'four-message SHA-3/SHAKE/cSHAKE SIMD'):
            matching = [row for row in rows if 'Windows x64 VBS ' + capability in row]
            assert len(matching) == 1, (path, capability)
            row, = matching
            assert 'Opt-in AVX2; development-tested; production signing not tested' in row
            assert row.endswith('| ❌ No |')
            for changed in (text.replace(row, ''),
                            text.replace(row, row + '\n' + row),
                            text.replace(row, row.replace('❌ No', '✅ Independently verified')),
                            text.replace(row, row.replace('production signing not tested', 'production qualified'))):
                try:
                    MODULE.validate_crate_document(path, changed)
                except MODULE.VerificationStatusError:
                    mutations += 1
                else:
                    raise AssertionError(f'Windows SIMD claim drift accepted: {path}')
            stale = dict(MODULE.CRATE_ROWS)
            stale[path.as_posix()] = [value for value in rows if value != row]
            with patch.object(MODULE, 'CRATE_ROWS', stale):
                try:
                    MODULE.validate_crate_document(path, text)
                except MODULE.VerificationStatusError:
                    mutations += 1
                else:
                    raise AssertionError(f'stale Windows SIMD inventory accepted: {path}')
    assert mutations == 30
    print('Windows SIMD status rejects 30 omission, duplicate, claim and inventory regressions')


def scoped_status_rows() -> None:
    """Review additions stay static; no qualification or verification upgrade."""
    root = SCRIPT.resolve().parents[2]
    counts = {
        "brynja-core": 1, "brynja-hash-sha2": 2, "brynja-hash-sha3": 2,
        "brynja-mac-kmac": 1, "brynja-hash-tuple": 3,
        "brynja-hash-parallel": 5, "brynja-hash-parallel-std": 5,
        "brynja-legacy-sha1": 2, "brynja-legacy-md5": 2,
        "brynja-crypto-cpu-std": 13, "brynja-legacy-sha1-std": 2, "brynja-legacy-md5-std": 2,
    }
    mutations = 0
    for crate, count in counts.items():
        path = Path("crates") / crate / "README.md"
        text = (root / path).read_text()
        rows = MODULE.CRATE_ROWS[path.as_posix()]
        added = [row for row in rows if "scoped" in row.lower() or "Checked borrowed" in row or "protected" in row.lower()]
        assert len(added) == count, (path, added)
        for row in added:
            capability, status, review = [cell.strip() for cell in row.strip("|").split("|")]
            assert review in ("❌ No", "❌ Not independently verified")
            for replacement in ("", row + "\n" + row,
                                f"| {capability} | ✅ Fully implemented | {review} |",
                                f"| {capability} | {status} | ✅ Independently verified |",
                                f"| {capability} | {status} | ✅ FIPS validated |"):
                assert replacement != row
                try:
                    MODULE.validate_crate_document(path, text.replace(row, replacement))
                except MODULE.VerificationStatusError:
                    mutations += 1
                else:
                    raise AssertionError(f"scoped capability mutation accepted: {path}: {row}")
            # Reproduce a stale inventory entry while leaving the real README intact.
            stale = dict(MODULE.CRATE_ROWS)
            stale[path.as_posix()] = [value for value in rows if value != row]
            with patch.object(MODULE, "CRATE_ROWS", stale):
                try:
                    MODULE.validate_crate_document(path, text)
                except MODULE.VerificationStatusError as error:
                    assert "capability status changed" in str(error), error
                    mutations += 1
                else:
                    raise AssertionError(f"stale scoped inventory accepted: {path}: {row}")
    assert sum(counts.values()) == 40 and mutations == 240
    print("Scoped/borrowed/protected status rows reject 240 omission, duplication, overclaim and stale-inventory regressions")


def resident_status_rows() -> None:
    root = SCRIPT.resolve().parents[2]
    mutations = 0
    rows_checked = 0
    for name, rows in MODULE.CRATE_ROWS.items():
        for row in rows:
            if 'Apple Silicon resident' not in row:
                continue
            rows_checked += 1
            warning = 'no dump exclusion'
            if row.startswith('| Apple Silicon resident byte/worker resources |'):
                warning = 'no dump exclusion or automatic cryptographic admission'
            elif 'no dump-exclusion guarantee' in row:
                warning = 'no dump-exclusion guarantee'
            assert warning in row and 'dump' in row
            text = (root / name).read_text()
            for changed in ('', row + '\n' + row,
                            row.replace(warning, 'qualified'),
                            row.replace('❌ No', '✅ Independently verified').replace(
                                '❌ Not independently verified', '✅ Independently verified')):
                assert changed != row
                try:
                    MODULE.validate_crate_document(Path(name), text.replace(row, changed))
                except MODULE.VerificationStatusError:
                    mutations += 1
                else:
                    raise AssertionError('resident status overclaim or omission accepted: ' + name)
    assert rows_checked == 9 and mutations == 36
    print('Resident status rejects 36 omission, duplicate and qualification/independent-review overclaims')


def completed_api_status_rows() -> None:
    """Completion is green without erasing limits or promoting candidate APIs."""
    root = SCRIPT.resolve().parents[2]
    checked = 0
    for crate, capabilities in {
        'brynja-legacy-md5': ('Ordinary batch AVX2 / NEON execution',
                            'Hardened batch AVX2 / NEON execution'),
        'brynja-legacy-md5-std': ('Ordinary hosted batch SIMD', 'Hardened hosted batch SIMD'),
        'brynja-hash-parallel': ('Opt-in accelerated scheduling and streaming',),
        'brynja-hash-parallel-std': ('Independently selected hardened root/worker acceleration',),
    }.items():
        path = Path('crates') / crate / 'README.md'
        text = (root / path).read_text()
        assert 'Qualification limits remain separate from implementation completion.' in text
        for capability in capabilities:
            row, = [r for r in MODULE.CRATE_ROWS[path.as_posix()]
                    if r.startswith('| ' + capability + ' |')]
            assert '| ✅ Implemented' in row and row.endswith('| ❌ No |')
            for replacement in (row.replace('✅ Implemented', '🚧 In progress'),
                                row.replace('❌ No', '✅ Independently verified')):
                try:
                    MODULE.validate_crate_document(path, text.replace(row, replacement))
                except MODULE.VerificationStatusError:
                    checked += 1
                else:
                    raise AssertionError('completion/review status regression accepted')
    cpu = (root / 'crates/brynja-crypto-cpu/README.md').read_text()
    assert '| RISC-V Zknh SHA-256/SHA-512 candidates | 🚧 QEMU/codegen only; unadmitted | ❌ No |' in cpu
    hmac = (root / 'crates/brynja-mac-hmac/README.md').read_text()
    assert '| SIMD batching and Windows enclave HMAC | ❌ Not implemented by this HMAC API | ❌ No |' in hmac
    assert checked == 12
    print('Completed API status rejects 12 stale/review promotions; unimplemented candidates retained')


def current_readme_milestones() -> None:
    """Current README prose must not reopen completed checkpoints generically."""
    root = SCRIPT.resolve().parents[2]
    paths = [root / 'README.md', *sorted((root / 'crates').glob('*/README.md'))]
    for path in paths:
        prose = ' '.join(path.read_text().split()).lower()
        for stale in ('qualification pending', 'qualification remains pending',
                      'qualification remain pending', 'qualification is pending',
                      'qualification-pending', 'await qualification',
                      'not yet release-qualified', 'pending cumulative retest'):
            assert stale not in prose, (path, stale)
    assert set(paths) == {root / 'README.md', *(m.with_name('README.md') for m in
                                                (root / 'crates').glob('*/Cargo.toml'))}
    print(f'{len(paths)} current READMEs retain no stale blanket qualification milestones')


def main() -> int:
    legacy_root_rows()
    inventory_coverage()
    crate_tables()
    hmac_status_rows()
    scoped_status_rows()
    windows_simd_status_rows()
    resident_status_rows()
    completed_api_status_rows()
    current_readme_milestones()
    MODULE.validate_document(Path("fixture.md"), BASE, (ROW,))
    MODULE.validate_document(Path("README.md"), ROOT, (ROW,))
    must_fail(BASE.replace(MODULE.HEADING, "## Status"), "heading")
    must_fail(BASE.replace("named independent reviewer", "reviewer"), "disclaimer")
    must_fail(BASE.replace(ROW, ""), "status row")
    must_fail(
        BASE
        + "| `other` | Other protocol | ✅ Verified |\n",
        "named independent reviewer",
    )
    try:
        MODULE.validate_document(
            Path("README.md"),
            ROOT.replace("no FIPS 140-3 validation", "no validation"),
            (ROW,),
        )
    except MODULE.VerificationStatusError as error:
        if "no FIPS 140-3 validation" not in str(error):
            raise
    else:
        raise AssertionError("root FIPS disclaimer regression unexpectedly passed")
    MODULE.validate_checkmarks(
        "| `example` | Example protocol | "
        "✅ Independently verified by Alice Example — "
        "[review report](security/reviews/example.md) |"
    )
    MODULE.validate_checkmarks(IMPLEMENTED)
    MODULE.validate_checkmarks(FULLY_IMPLEMENTED)
    MODULE.validate_checkmarks(OWNED_IMPLEMENTED)
    try:
        MODULE.validate_checkmarks(
            "| Example capability | ✅ Probably implemented | ❌ Not verified |"
        )
    except MODULE.VerificationStatusError as error:
        if "exactly" not in str(error):
            raise
    else:
        raise AssertionError("ambiguous implementation checkmark unexpectedly passed")
    for invalid, expected in (
        (
            "| Example capability | ✅ Implemented | ✅ crate | "
            "❌ Not independently verified |",
            "owning-crate column",
        ),
        (
            "| Example capability | ✅ Implemented | `example-crate` | "
            "✅ Verified |",
            "named independent reviewer",
        ),
    ):
        try:
            MODULE.validate_checkmarks(invalid)
        except MODULE.VerificationStatusError as error:
            if expected not in str(error):
                raise
        else:
            raise AssertionError(f"four-column status regression passed: {expected}")
    MODULE.validate_readme_split(b"full GitHub README\n", b"compact crate README\n")
    # Do not force removal of warnings or examples just to meet a line budget.
    for lines in (200, 201, 500, 501, 2000):
        MODULE.validate_readme_split(b"full GitHub README\n", b"documentation\n" * lines)
    for root_readme, crate_readme, expected in (
        (b"same\n", b"same\n", "purpose-specific"),
        (b"same\n" * 2000, b"same\n" * 2000, "purpose-specific"),
    ):
        try:
            MODULE.validate_readme_split(root_readme, crate_readme)
        except MODULE.VerificationStatusError as error:
            if expected not in str(error):
                raise
        else:
            raise AssertionError(f"README split regression passed: {expected}")
    MODULE.validate_support_document(Path("support.md"), SUPPORT)
    component = (
        "This crate-level assurance inventory does not claim a consumer-usable "
        "cryptographic capability. A named independent reviewer is required. "
        "There is no FIPS 140-3 validation. "
        + COMPONENT_COMPLETION
        + "\n"
        + "\n".join(MODULE.COMPONENT_ROWS)
    )
    MODULE.validate_component_document(Path("component.md"), component)
    for stale in (
        "The combined cross-backend acceptance remains pending through v0.24.11. "
        "Both expanded families therefore remain **In progress**.",
        "Both expanded families are therefore **In progress**.",
    ):
        try:
            MODULE.validate_component_document(
                Path("component.md"), component.replace(COMPONENT_COMPLETION, stale)
            )
        except MODULE.VerificationStatusError as error:
            if "acceptance status" not in str(error):
                raise
        else:
            raise AssertionError("stale SHA-2/SHA-3 status unexpectedly passed")
    try:
        MODULE.validate_support_document(
            Path("support.md"), SUPPORT.replace("linked review evidence", "evidence")
        )
    except MODULE.VerificationStatusError as error:
        if "linked review evidence" not in str(error):
            raise
    else:
        raise AssertionError("support note without linked evidence unexpectedly passed")
    print("verification-status broken fixtures: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
