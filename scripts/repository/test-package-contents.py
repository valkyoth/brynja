#!/usr/bin/env python3
"""Regressions for publication content, independent of crypto qualification."""
from pathlib import Path
import unittest

import package_contents as contents


class ContentsTests(unittest.TestCase):
    def setUp(self):
        self.package = {"name": "brynja-core", "include": contents.SOURCE_INCLUDE.copy()}
        self.members = sorted(contents.REQUIRED | {"Cargo.lock", "Cargo.toml.orig",
            ".cargo_vcs_info.json", "src/nested/module.rs", "src/unit_tests.rs"})

    def test_metadata_and_nested_source_are_retained(self):
        contents.validate(self.package, self.members, ["src/nested/module.rs", "src/unit_tests.rs"])

    def test_each_required_file_is_required(self):
        for name in contents.REQUIRED:
            with self.subTest(name=name), self.assertRaises(ValueError):
                contents.validate(self.package, [p for p in self.members if p != name])

    def test_repository_material_rejected_for_all_crates(self):
        for name in contents.REPOSITORY_ONLY:
            for package in (self.package, {"name": "not-yet-migrated"}):
                with self.subTest(name=name, package=package), self.assertRaises(ValueError):
                    contents.validate(package, [*self.members, f"{name}/capture.json"])

    def test_fixtures_and_build_inputs_cannot_sneak_into_lean_archives(self):
        for name in ("tests/vector.rs", "benches/bench.rs", "examples/demo.rs",
                     "PENTEST.md", "capture.json", "src/observations.json", "build.rs"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                contents.validate(self.package, [*self.members, name])

    def test_source_removal_rejected(self):
        with self.assertRaisesRegex(ValueError, "Rust source missing"):
            contents.validate(self.package, self.members, ["src/missing.rs"])

    def test_ambiguous_names_rejected(self):
        for name in ("../src/x.rs", "/src/x.rs", "src//x.rs", "src/./x.rs", "src\\x.rs", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                contents.validate(self.package, [*self.members, name])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            contents.validate(self.package, [*self.members, self.members[0]])

    def test_manifest_restriction_cannot_be_removed(self):
        for change in ({"include": []}, {"include": ["**"]}, {"exclude": ["src/nested"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                contents.validate({**self.package, **change}, self.members)

    def test_real_migrated_manifests(self):
        root = Path(__file__).resolve().parents[2]
        for name in contents.MIGRATED:
            manifest = root / "crates" / name / "Cargo.toml"
            sources = [p.relative_to(manifest.parent).as_posix()
                       for p in (manifest.parent / "src").rglob("*.rs")]
            contents.check(manifest, sorted(contents.REQUIRED | set(sources)))

    def test_unpublished_fixture_support_is_not_trimmed(self):
        contents.validate({"name": "brynja-test-support", "publish": False}, [*self.members, "tests/helper.rs"])

    def test_missing_promised_integration_test_is_not_a_lean_package_notice(self):
        manifest = Path(__file__).resolve().parents[2] / "crates/brynja-legacy-hkdf/Cargo.toml"
        with self.assertRaisesRegex(ValueError, "differs from reviewed standalone tests"):
            contents.check(manifest, self.members)

    def test_reviewed_test_payloads_do_not_grant_other_exceptions(self):
        for crate, allowed, rejected in (
            ("brynja-legacy-hkdf", ["tests/derivation.rs"], "tests/other.rs"),
            ("brynja-crypto", ["tests/aead_pair.rs", *contents.AES_VECTOR_FILES],
             "tests/fixtures/aes128/unreviewed.rsp"),
        ):
            contents.validate({"name": crate}, [*self.members, *allowed])
            with self.assertRaisesRegex(ValueError, "standalone tests"):
                contents.validate({"name": crate}, [*self.members, rejected])

    def test_new_publishable_packages_cannot_restore_test_payloads(self):
        for declaration in ({}, {"publish": ["crates-io"]}):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, "standalone tests"):
                contents.validate({"name": "future-crate", **declaration}, [*self.members, "tests/vector.txt"])

    def test_poly1305_archive_requires_exact_regression_payload(self):
        crate = {"name": "brynja-mac-poly1305"}
        cases = ["tests/vectors.rs", "tests/data/rfc8439.tsv"]
        contents.validate(crate, self.members + cases)
        for wrong in ([], cases[:1], cases[1:], cases + ["tests/unreviewed.rs"]):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "Poly1305 archive"):
                contents.validate(crate, self.members + wrong)

    def test_new_codecs_ship_only_the_reviewed_contract_and_notices(self):
        ber = ["tests/" + suite + ".rs" for suite in
               ("framing", "values", "strings", "schema", "associated", "stream", "temporal", "tags",
                "write_framing", "write_values", "write_schema", "write_stream", "write_secret", "encode/mod")]
        cer = ["tests/" + suite + ".rs" for suite in
               ("framing", "values", "strings", "schema", "associated", "stream",
                "write_values", "write_schema", "write_stream", "write_secret", "write_sequence")]
        for name, extras in (("asn1", ["LICENSE-UNICODE", "tests/contents.rs"]), ("ber", ber), ("cer", cer)):
            crate = {"name": "brynja-encoding-" + name, "include": [*contents.SOURCE_INCLUDE, *extras]}
            members = self.members + extras
            contents.validate(crate, members)
            for missing in extras:
                with self.subTest(name=name, missing=missing), self.assertRaises(ValueError):
                    contents.validate(crate, [item for item in members if item != missing])
            for extra in ("tests/other.rs", "build.rs", "src/table.txt"):
                with self.subTest(name=name, extra=extra), self.assertRaises(ValueError):
                    contents.validate(crate, members + [extra])
            with self.assertRaises(ValueError):
                contents.validate(crate, members, ["src/missing.rs"])
            for edit in ({"exclude": extras}, {"include": [*contents.SOURCE_INCLUDE, "tests/**/*.rs"]}):
                with self.assertRaises(ValueError):
                    contents.validate({**crate, **edit}, members)

    def test_der_contract_requires_exact_manifest_and_members(self):
        test = "tests/reader_contract.rs"
        notice = "LICENSE-UNICODE"
        crate = {"name": "brynja-encoding-der", "include": [*contents.SOURCE_INCLUDE, notice, test]}
        crate["include"].insert(crate["include"].index("README.md") + 1, "REFERENCE.md")
        with self.assertRaisesRegex(ValueError, "reference missing"):
            contents.validate(crate, self.members + [notice, test])
        base = self.members + ["REFERENCE.md"]
        contents.validate(crate, base + [notice, test])
        for members in ([test], [notice], [notice, "tests/other.rs"], [notice, test, "tests/other.rs"], [notice, test, "build.rs"]):
            with self.subTest(members=members), self.assertRaises(ValueError):
                contents.validate(crate, base + members)
        for change in ({"include": [*contents.SOURCE_INCLUDE, test]}, {"include": [*contents.SOURCE_INCLUDE, notice, "tests/**/*.rs"]},
                       {"exclude": [test]}, {"name": "future-crate"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                contents.validate({**crate, **change}, base + [notice, test])


if __name__ == "__main__":
    unittest.main()
