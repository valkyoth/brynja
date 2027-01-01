"""Prevent the BER inventory and the production dependency boundary from drifting."""
import copy
import tomllib
import unittest
from unittest.mock import patch

import ber_answers
import ber_interop
import ber_matrix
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
        self.assertEqual(len(self.tests['asn1_contents']), 6)
        self.assertIn('jis_c6225_identifiers_and_parameter_boundaries', self.tests['asn1_contents'])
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
        self.assertEqual(sum(hosted.values()), 107)
        self.assertEqual([k for k in packaged if policy.suite_flags(k)], ['ber_write_secret'])

    def test_external_answers_cover_all_assigned_tags_and_both_schema_routes(self):
        examples = [*ber_answers.primitives(), *ber_answers.structures()]
        tags = {row[1] if row[0] == 31 else row[0] & 31 for row in examples if row[0] < 64}
        self.assertEqual(tags, set(range(1, 37)) - {15})
        self.assertEqual(len(examples), 61)
        lines = ['BER-WIRE [' + row.hex(' ').replace(' ', ', ') + ']' for row in examples]
        ber_answers.verify('\n'.join(reversed(lines)))
        for altered in (lines[1:], lines + lines[:1], ['BER-WIRE [01, 01, 00]', *lines[1:]],
                        [*lines, 'BER-WIRE [q]']):
            with self.assertRaises(ValueError):
                ber_answers.verify('\n'.join(altered))

    def test_both_facade_routes_are_required_by_name(self):
        for route, names in ber_matrix.ROUTES.items():
            lines = [f'test {name} ... ok' for name in sorted(names)]
            summary = f'test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
            ber_matrix.passed(route, '\n'.join([*lines, summary]))
            for bad in (lines[1:], [*lines, lines[0]], [*lines[:-1], lines[0]]):
                with self.assertRaises(ValueError):
                    ber_matrix.passed(route, '\n'.join([*bad, summary]))
            with self.assertRaises(ValueError):
                ber_matrix.passed(route, '\n'.join([*lines, summary.replace('0 ignored', '1 ignored')]))

    def test_external_graph_is_local_and_tracks_the_selected_features(self):
        def metadata(names, flags):
            packages, nodes = [], []
            for name in sorted(names | {'ber-acceptance'}):
                folder = ROOT if name == 'ber-acceptance' else ROOT / 'vendor' / name
                packages.append(dict(id=name, name=name, source=None, manifest_path=str(folder / 'Cargo.toml')))
                nodes.append(dict(id=name, features=flags.get(name, [])))
            return dict(packages=packages, resolve=dict(nodes=nodes))

        facade = ber_matrix.FACADE
        plain = {ASN1, BER}
        secret = {BER: ['secret-output']}
        ber_matrix.graph(metadata(plain, {}), ROOT, 'direct')
        ber_matrix.graph(metadata(plain | {'brynja-core'}, secret), ROOT, 'direct-secret')
        ber_matrix.graph(metadata(facade, {}), ROOT, 'baseline')
        ber_matrix.graph(metadata(facade | {BER}, {'brynja': ['ber']}), ROOT, 'facade')
        for route, names, flags in (
                ('baseline', facade | {BER}, {}), ('direct', plain - {ASN1}, {}),
                ('direct', plain | {'brynja-core'}, {}), ('direct', plain, secret),
                ('direct-secret', plain | {'brynja-core'}, {}),
                ('facade', facade | {BER}, {'brynja': ['ber'], DER: ['secret-output']}),
                ('facade-secret', facade | {BER}, {'brynja': ['ber'], **secret})):
            with self.subTest(route=route, flags=flags), self.assertRaises(ValueError):
                ber_matrix.graph(metadata(names, flags), ROOT, route)
        for change in (dict(source='registry'), dict(manifest_path=str(ROOT / 'Cargo.toml'))):
            info = metadata(plain, {})
            next(p for p in info['packages'] if p['name'] == BER).update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                ber_matrix.graph(info, ROOT, 'direct')

    def test_interop_requires_the_pinned_version_and_hash(self):
        with patch.object(ber_interop.metadata, 'version', side_effect=ber_interop.metadata.PackageNotFoundError):
            with self.assertRaisesRegex(ValueError, 'Missing pyasn1'):
                ber_interop.verified_version()
        with patch.object(ber_interop.metadata, 'version', return_value='0.6.4'):
            with self.assertRaisesRegex(ValueError, 'pinned pyasn1'):
                ber_interop.verified_version()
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

    def test_pinned_codec_packages_cannot_be_substituted(self):
        for name in (ASN1, BER, DER):
            for change in ({'version': '*'}, {'path': 'elsewhere'}, {'features': ['permissive']}):
                edited = copy.deepcopy(self.workspace)
                edited['workspace']['dependencies'][name].update(change)
                with self.subTest(package=name, change=change), self.assertRaises(ValueError):
                    policy.boundaries(self.packages, edited)


if __name__ == '__main__':
    unittest.main()
