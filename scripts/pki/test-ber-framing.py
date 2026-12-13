"""Prevent the BER inventory and the production dependency boundary from drifting."""
import copy
import tomllib
import unittest
from unittest.mock import patch

import ber_interop
import ber_progress as policy
import der_hosted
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
                    policy.inventory(self.document.replace(row, replacement), self.tests)

    def test_no_changed_reader_tag_or_empty_future_case(self):
        for old, new in (('Reader::close', 'Reader::begin'), ('8.5 | 9', '8.5 | 10'),
                         ('8.11 | 17', '8.11 | 16'), ('Identifier and explicit value relationship; reject conflicting types', ''),
                         ('mixed_nesting_preserves_every_original_span', 'invented')):
            with self.subTest(field=old), self.assertRaises(ValueError):
                policy.inventory(self.document.replace(old, new), self.tests)

    def test_hosted_suite_counts_match_archive(self):
        packaged = {target: count for target, (_, _, count) in policy.SUITES.items()}
        hosted = {t: n for t, n in der_hosted.SUITES.items() if t.startswith(('ber_', 'asn1_'))}
        self.assertEqual(hosted, packaged)
        self.assertEqual(sum(hosted.values()), 106)
        self.assertEqual([k for k in packaged if policy.suite_flags(k)], ['ber_write_secret'])

    def test_optional_interop_requires_the_pinned_version_and_hash(self):
        ber_interop.require_version('0.6.5')
        for version in ('0.6.4', '0.6.5rc1', '0.6.6'):
            with self.assertRaises(ValueError):
                ber_interop.require_version(version)
        with patch('pathlib.Path.read_text', return_value='pyasn1==0.6.5'):
            with self.assertRaises(ValueError):
                ber_interop.require_version('0.6.5')

    def test_typed_witnesses_are_named_and_bound_to_the_clause(self):
        for clause, (reader, *tests) in policy.READERS.items():
            row, = (line for line in self.document.splitlines() if line.startswith('| ' + clause + ' |'))
            for field in (reader, *tests):
                with self.subTest(clause=clause, field=field), self.assertRaises(ValueError):
                    policy.inventory(self.document.replace(row, row.replace(field, 'unknown')), self.tests)
        for test in self.tests['ber_stream']:
            with self.subTest(test=test), self.assertRaises(ValueError):
                policy.inventory(self.document.replace(test, 'unknown'), self.tests)

    def test_writer_bindings_cover_both_tables(self):
        self.assertEqual(policy.WRITERS.keys(), policy.TYPED.keys() | policy.FRAMING.keys())
        for clause, tests in policy.WRITERS.items():
            row, = (line for line in self.document.splitlines() if line.startswith('| ' + clause + ' |'))
            for name in tests:
                replaced = self.document.replace(row, row.replace(name, 'wrong_test'))
                with self.subTest(clause=clause, test=name), self.assertRaises(ValueError):
                    policy.inventory(replaced, self.tests)

    def test_core_remains_an_explicit_writer_opt_in(self):
        for name in (DER, BER):
            for key, value in (('default', ['secret-output']), ('secret-output', [])):
                edited = copy.deepcopy(self.packages)
                edited[name]['features'][key] = value
                with self.subTest(name=name, key=key), self.assertRaises(ValueError):
                    policy.boundaries(edited, self.workspace)
            edited = copy.deepcopy(self.packages)
            del edited[name]['dependencies']['brynja-core']['optional']
            with self.subTest(name=name), self.assertRaises(ValueError):
                policy.boundaries(edited, self.workspace)

    def test_every_registered_test_is_required(self):
        for target in self.tests.keys() - {'asn1_contents'}:
            edited = copy.deepcopy(self.tests)
            edited[target].pop()
            with self.subTest(target=target), self.assertRaises(ValueError):
                policy.inventory(self.document, edited)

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
