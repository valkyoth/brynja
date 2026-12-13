"""Prevent the v0.34.7 inventory and the production dependency boundary from drifting."""
import copy
import tomllib
import unittest

import ber_progress as policy
from ber_progress import ASN1, BER, DER, PKI, ROOT


class BerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tests = policy.load()
        cls.document = (policy.FOLDER / 'README.md').read_text()
        cls.workspace = tomllib.loads((ROOT / 'Cargo.toml').read_text())
        cls.packages = {name: tomllib.loads((ROOT / 'crates' / name / 'Cargo.toml').read_text())
                        for name in (ASN1, BER, DER, PKI)}

    def test_registered_names_and_reader_symbols(self):
        self.assertEqual(len(self.tests['ber_framing']), 12)
        self.assertEqual(len(self.tests['asn1_contents']), 5)
        for reader in set(policy.FRAMING.values()):
            owner, function = reader.split('::')
            module = ROOT / 'crates' / BER / 'src' / (owner.lower() + '.rs')
            self.assertIn('fn ' + function + '(', module.read_text())
        assigned = {int(tag) for tags in policy.TYPED.values() if tags != 'schema' for tag in tags.split(',')}
        self.assertEqual(assigned, set(range(1, 37)) - {15})

    def test_no_missing_or_duplicate_rule_or_early_claim(self):
        for clause in policy.FRAMING.keys() | policy.TYPED.keys():
            row, = (line for line in self.document.splitlines() if line.startswith('| ' + clause + ' |'))
            for replacement in ('', row + '\n' + row, row.replace(clause, '8.99', 1)):
                with self.subTest(clause=clause), self.assertRaises(ValueError):
                    policy.inventory(self.document.replace(row, replacement), self.tests['ber_framing'])

    def test_no_changed_reader_tag_or_empty_future_case(self):
        for old, new in (('Reader::close', 'Reader::begin'), ('8.5 | 9', '8.5 | 10'),
                         ('8.11 | 17', '8.11 | 16'), ('Identifier and explicit value relationship; reject conflicting types', ''),
                         ('mixed_nesting_preserves_every_original_span', 'invented')):
            with self.subTest(field=old), self.assertRaises(ValueError):
                policy.inventory(self.document.replace(old, new), self.tests['ber_framing'])

    def test_no_codec_back_edges_or_permissive_features(self):
        for name, dependency in ((ASN1, DER), (ASN1, 'other'), (BER, DER), (DER, BER), (PKI, BER)):
            for kind in ('dependencies', 'build-dependencies', 'dev-dependencies', 'target'):
                edited = copy.deepcopy(self.packages)
                edited[name].setdefault(kind, {})[dependency] = {'version': '1', 'optional': True}
                with self.subTest(name=name, kind=kind), self.assertRaises(ValueError):
                    policy.boundaries(edited, self.workspace)
            edited = copy.deepcopy(self.packages)
            edited[name]['features']['permissive'] = []
            with self.subTest(name=name), self.assertRaises(ValueError):
                policy.boundaries(edited, self.workspace)

    def test_shared_package_cannot_be_substituted(self):
        for change in ({'version': '*'}, {'path': 'elsewhere'}, {'features': ['permissive']}):
            edited = copy.deepcopy(self.workspace)
            edited['workspace']['dependencies'][ASN1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                policy.boundaries(self.packages, edited)


if __name__ == '__main__':
    unittest.main()
