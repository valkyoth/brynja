#!/usr/bin/env python3
"""Positive and broken-source controls for the bounded HKDF owner inventory."""
import copy
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

import hkdf_owner_contract as contract

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/hkdf'))
import hkdf_cleanup


class CompilerInputTests(unittest.TestCase):
    def test_exact_hash_on_both_owner_and_operation(self):
        for name in ('prk_sha3_256', 'sha3_256::expand_parts'):
            good = f"fn {name}(_1: Prk<'_, Sha3_256>) -> DerivedKey<'_, Sha3_256> {{"
            hkdf_cleanup.require_marker(good, name, 'sha3_256')
            for other in (good.replace('Sha3_256', 'Sha256'), good.replace('Sha3_256', 'Sha3_512', 1),
                          good.replace(name, name + '_other'), good + '\n' + good):
                with self.assertRaisesRegex(ValueError, 'algorithm mismatch'):
                    hkdf_cleanup.require_marker(other, name, 'sha3_256')

    def test_one_artifact_set_for_either_cargo_layout(self):
        for layout in ('deps', 'build/brynja-example/123/out'):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                out = root / 'target/x86_64-unknown-linux-gnu/release' / layout
                out.mkdir(parents=True)
                expected = {ext: ext for ext in ('mir', 'll', 's')}
                for ext in expected:
                    (out / f'brynja_example-123.{ext}').write_text(ext)
                self.assertEqual(hkdf_cleanup.artifacts(root, 'brynja_example'), expected)
                assembly = out / 'brynja_example-123.s'
                assembly.rename(out / 'brynja_example-456.s')
                with self.assertRaisesRegex(ValueError, 'mixed'):
                    hkdf_cleanup.artifacts(root, 'brynja_example')
                assembly.touch()
                with self.assertRaisesRegex(ValueError, 'ambiguous'):
                    hkdf_cleanup.artifacts(root, 'brynja_example')

    def test_compiler_scope(self):
        self.assertEqual(hkdf_cleanup.compilers('modern'), ('1.90.0', '1.99.1', '1.100.1'))
        self.assertEqual(hkdf_cleanup.compilers('legacy'), ('1.90.0', '1.99.1'))
        with self.assertRaises(ValueError):
            hkdf_cleanup.compilers('unknown')


class OwnerContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for path in (contract.MODERN, contract.LEGACY, "verification/checks.toml"):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text((ROOT / path).read_text())
        self.owner = {"id": contract.ID, **copy.deepcopy(contract.RECORD)}
        policy = tomllib.loads((ROOT / "security/cryptographic-api-profile-policy.toml").read_text())
        self.current = policy["current-secret-owner"]
        self.registered = policy["registered-secret-owner"]

    def validate(self):
        contract.validate(self.root, self.owner, self.registered, self.current)

    def mutate(self, path, old, new):
        file = self.root / path
        source = file.read_text()
        self.assertIn(old, source)
        file.write_text(source.replace(old, new))

    def test_current_contract(self):
        self.validate()

    def test_reject_qualification_promotion(self):
        self.owner["qualification"] = "complete"
        with self.assertRaisesRegex(ValueError, "canonical record"):
            self.validate()

    def test_reject_missing_core_owner(self):
        self.current = [c for c in self.current if c["id"] != "core.owned-secret-region"]
        with self.assertRaisesRegex(ValueError, "delegated clearing"):
            self.validate()

    def test_reject_missing_hmac_owner(self):
        self.registered = [c for c in self.registered if c["id"] != "registered.algorithm.hmac"]
        with self.assertRaisesRegex(ValueError, "delegated clearing"):
            self.validate()

    def test_reject_nonclearing_modern_field(self):
        self.mutate(contract.MODERN, "region: OwnedSecretRegion<'a>", "region: &'a mut [u8]")
        with self.assertRaisesRegex(ValueError, "exact clearing region"):
            self.validate()

    def test_reject_nonclearing_legacy_output(self):
        self.mutate(contract.LEGACY, "Option<OwnedSecretRegion<'a>>", "Option<&'a mut [u8]>")
        with self.assertRaisesRegex(ValueError, "exact clearing region"):
            self.validate()

    def test_reject_invented_destructor(self):
        self.mutate(contract.MODERN, "pub struct DerivedKey", "impl Drop for Prk {}\npub struct DerivedKey")
        with self.assertRaisesRegex(ValueError, "direct destructor"):
            self.validate()

    def test_reject_replaced_compiler_command(self):
        self.mutate("verification/checks.toml", '"scripts/hkdf/check-hkdf-owner-cleanup.py", "modern"',
                    '"scripts/hkdf/check-hkdf-owner-cleanup.py", "legacy"')
        with self.assertRaisesRegex(ValueError, "missing or replaced"):
            self.validate()

    def test_reject_replaced_operation_command(self):
        self.mutate("verification/checks.toml", '"scripts/hkdf/check-hkdf-operation-cleanup.py", "modern"',
                    '"scripts/hkdf/check-hkdf-operation-cleanup.py", "legacy"')
        with self.assertRaisesRegex(ValueError, "missing or replaced"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
