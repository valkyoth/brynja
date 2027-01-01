"""Lock the CER clause map, public and guarded graphs and retained replay."""
import copy
import hashlib
from pathlib import Path
import re
import tomllib
import unittest

import cer_matrix as matrix
import x690_matrix as joint
import x690_interop

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'assurance/cer-foundation'
CER = ROOT / 'crates/brynja-encoding-cer'
REPORT = FOLDER / 'v0.35.1-platforms.tsv'
PREVIOUS = FOLDER / 'v0.35.0-platforms.tsv'
REPORT_SHA = '53ce7f4bb260c3910dec5d99e655f912a34a04a3ca456b9d5cd764b6e06b036a'
PREVIOUS_SHA = '03ec3539868919ff2d90732ec997beaf43de2967a203dd8bd0d8d5baa25a4d11'
ACCEPTANCE = FOLDER / 'v0.35.2-platforms.tsv'
ACCEPTANCE_SHA = '502d08b610b0c2077a698b9a8cbd6c4c56253c5dd34de50c0793fdded2384b55'
PLATFORMS = {
    'aarch64-apple-darwin': ('native',),
    'aarch64-unknown-linux-musl': ('native', 'qemu-user'),
    'riscv64gc-unknown-linux-gnu': ('native', 'qemu-user'),
    'x86_64-pc-windows-msvc': ('host-cpu-kvm',),
    'x86_64-unknown-linux-gnu': ('native',),
}


def platform_report(data, suites=matrix.SUITES, expected_sha=REPORT_SHA):
    remaining = {(arch, mode, version, name) for arch, modes in PLATFORMS.items()
                 for mode in modes for version in matrix.ENDPOINTS for name in suites}
    lines = data.decode('ascii').splitlines()
    if not lines or lines[0] != 'target\texecution\trust\tsuite\tpassed\texecutable_sha256':
        raise ValueError('wrong CER platform header')
    binaries = {}
    for line in lines[1:]:
        arch, mode, version, name, count, digest = line.split('\t')
        row = (arch, mode, version, name)
        if (row not in remaining or count != str(suites[name])
                or not re.fullmatch('[a-f0-9]{64}', digest)):
            raise ValueError('unexpected, duplicate or incomplete CER platform result')
        remaining.remove(row)
        if binaries.setdefault((arch, version, name), digest) != digest:
            raise ValueError('different native and emulated CER executables')
    if remaining:
        raise ValueError('missing CER platform result')
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise ValueError('frozen CER platform record changed')
    return len(binaries)

def clauses(document):
    required = {f'8.1.{i}' for i in range(1, 6)} | {f'8.{i}' for i in range(2, 27)}
    required |= {f'9.{i}' for i in range(1, 4)} | {f'11.{i}' for i in range(1, 10)}
    tests = {f'`{name}`' for suite in matrix.TESTS.values() for name in suite}
    tags = set()
    for line in document.splitlines():
        if not re.match(r'^\| \d', line):
            continue
        clause, numbers, claim, reader, writer = line.strip('| ').split(' | ')
        if clause not in required or not claim or reader not in tests or writer not in tests:
            raise ValueError('duplicate or invalid clause reference')
        required.remove(clause)
        if numbers not in ('schema', 'all'):
            tags.update(map(int, numbers.split(',')))
    if required or tags != set(range(1, 37)) - {15}:
        raise ValueError('missing clause or tag')


class CodecContract(unittest.TestCase):
    def test_inventory(self):
        for suite, expected in matrix.TESTS.items():
            source = (FOLDER / 'consumer/src/lib.rs' if suite == 'cer_consumer' else
                      CER / 'tests' / (suite.removeprefix('cer_') + '.rs'))
            names = re.findall(r'^#\[test\]\nfn (\w+)\(', source.read_text(), re.MULTILINE)
            self.assertCountEqual(expected, names)
        self.assertEqual(sum(matrix.SUITES[k] for k in matrix.PUBLIC), 68)
        self.assertEqual(sum(matrix.SUITES.values()), 74)

    def test_clauses_and_registered_limit(self):
        doc = (FOLDER / 'README.md').read_text()
        clauses(doc)
        row, = [line for line in doc.splitlines() if line.startswith('| 9.3 |')]
        for bad in ('', row + '\n' + row, row.replace('x690_nested', 'x690_missing'),
                    row.replace('nested_choice_set', 'missing_writer')):
            with self.assertRaises(ValueError):
                clauses(doc.replace(row, bad))
        self.assertIn('JIS C 6225:1979', doc)
        self.assertIn('1C 4E–53', doc)
        self.assertIn('JIS C 6225:1979 CEX command and operand tables | ✅ | ❌ |',
                      (CER / 'README.md').read_text())

    def test_codec_boundary(self):
        manifest = tomllib.loads((CER / 'Cargo.toml').read_text())
        self.assertEqual(manifest['features'], {'default': [], 'secret-output': ['dep:brynja-core']})
        self.assertEqual(manifest['dependencies'], {
            matrix.SHARED: {'workspace': True}, matrix.CORE: {'workspace': True, 'optional': True},
        })
        self.assertFalse(manifest.keys() & {'target', 'build-dependencies', 'dev-dependencies'})
        for other in (matrix.SHARED, 'brynja-encoding-ber', 'brynja-encoding-der', 'brynja-pki'):
            self.assertNotIn('brynja-encoding-cer', (ROOT / 'crates' / other / 'Cargo.toml').read_text())
        facade = tomllib.loads((ROOT / 'crates/brynja/Cargo.toml').read_text())
        self.assertEqual(facade['dependencies']['brynja-encoding-cer'], {'workspace': True, 'optional': True})
        self.assertEqual(facade['features']['default'], [])
        self.assertEqual(facade['features']['cer'], ['dep:brynja-encoding-cer'])
        self.assertEqual(facade['features']['cer-secret-output'], ['cer', 'brynja-encoding-cer/secret-output'])
        source = (CER / 'src/lib.rs').read_text()
        self.assertIn('#![no_std]', source)
        self.assertIn('#![forbid(unsafe_code)]', source)
        self.assertFalse((CER / 'build.rs').exists())

    def test_platform_rows(self):
        self.assertEqual(hashlib.sha256(PREVIOUS.read_bytes()).hexdigest(), PREVIOUS_SHA)
        data = REPORT.read_bytes()
        self.assertEqual(platform_report(data), 120)
        rows = data.splitlines(keepends=True)
        for bad in (b''.join(rows[1:]), data + rows[-1], data[:-len(rows[-1])],
                    data.replace(b'\tnative\t', b'\tbuild-only\t', 1),
                    data.replace(b'\tcer_schema\t8\t', b'\tcer_schema\t7\t', 1)):
            with self.assertRaises(ValueError):
                platform_report(bad)
        for mode, reason in ((b'qemu-user', 'different native'), (b'host-cpu-kvm', 'frozen')):
            row = next(r for r in rows if mode in r)
            changed = row[:-2] + (b'0' if row[-2:-1] != b'0' else b'1') + b'\n'
            with self.assertRaisesRegex(ValueError, reason):
                platform_report(data.replace(row, changed))

    def test_graph(self):
        names = [matrix.SHARED, *matrix.LEAVES, 'cer-consumer']
        packages, nodes = [], []
        for name in names:
            folder = ROOT if name == 'cer-consumer' else ROOT / 'vendor' / name
            packages.append(dict(id=name, name=name, source=None, manifest_path=str(folder / 'Cargo.toml')))
            deps = list(matrix.LEAVES) if name == 'cer-consumer' else [] if name == matrix.SHARED else [matrix.SHARED]
            nodes.append(dict(id=name, dependencies=deps, features=[]))
        info = {'packages': packages, 'resolve': {'nodes': nodes}}
        matrix.graph(info, ROOT)
        for change in (dict(features=['secret-output']), dict(dependencies=['brynja-encoding-ber']),
                       dict(dependencies=[matrix.SHARED, 'brynja-encoding-der'])):
            bad = copy.deepcopy(info)
            bad['resolve']['nodes'][2].update(change)
            with self.assertRaises(ValueError):
                matrix.graph(bad, ROOT)
        for change in (dict(source='registry'), dict(manifest_path=str(CER / 'Cargo.toml'))):
            bad = copy.deepcopy(info)
            bad['packages'][2].update(change)
            with self.assertRaises(ValueError):
                matrix.graph(bad, ROOT)

        packages.append(dict(id=matrix.CORE, name=matrix.CORE, source=None,
                             manifest_path=str(ROOT / 'vendor' / matrix.CORE / 'Cargo.toml')))
        nodes.append(dict(id=matrix.CORE, dependencies=[], features=[]))
        for node in nodes:
            if node['id'] in ('cer-consumer', 'brynja-encoding-cer'):
                node['features'].append('secret-output')
                node['dependencies'].append(matrix.CORE)
        matrix.graph(info, ROOT, guarded=True)
        with self.assertRaises(ValueError):
            matrix.graph(info, ROOT)
        for i in range(len(nodes)):
            bad = copy.deepcopy(info)
            deps = bad['resolve']['nodes'][i]['dependencies']
            if matrix.CORE in deps:
                deps.remove(matrix.CORE)
            else:
                deps.append(matrix.CORE)
            with self.assertRaises(ValueError):
                matrix.graph(bad, ROOT, guarded=True)
            bad = copy.deepcopy(info)
            bad['resolve']['nodes'][i]['features'].append('extra')
            with self.assertRaises(ValueError):
                matrix.graph(bad, ROOT, guarded=True)

    def test_named_results_cannot_drop_or_duplicate_cases(self):
        for suite, cases in matrix.TESTS.items():
            tests = [f'test {case} ... ok' for case in cases]
            summary = (f'test result: ok. {len(cases)} passed; 0 failed; 0 ignored; '
                       '0 measured; 0 filtered out; finished in 0.01s')
            matrix.passed([suite], '\n'.join([*tests, summary]))
            for lines in (tests[:-1], [tests[1], *tests[1:]], [*tests, summary]):
                with self.assertRaises(ValueError):
                    matrix.passed([suite], '\n'.join([*lines, summary]))
            with self.assertRaises(ValueError):
                matrix.passed([suite], '\n'.join([*tests, summary.replace('0 ignored', '1 ignored')]))


class X690Acceptance(unittest.TestCase):
    def test_supplementary_cer_answers(self):
        cases = list(x690_interop.cer_cases())
        self.assertEqual([name for name, _, _ in cases], [
            'bits-999', 'bits-1000', 'bits-1001', 'named', 'implicit', 'binary',
            'nr3', 'default', 'changed', 'choice', 'external', 'pdv',
        ])
        wire = {name: data for name, data, _ in cases}
        self.assertEqual(wire['bits-999'][:5], bytes.fromhex('03 82 03 e8 00'))
        self.assertEqual(len(wire['bits-999']), 1004)
        for n, tail in [(1000, '03 02 00 f6'), (1001, '03 03 00 f6 f7')]:
            self.assertEqual(wire[f'bits-{n}'], b'\x23\x80' + wire['bits-999']
                             + bytes.fromhex(tail) + b'\0\0')
        # X.690 §9.3 orders by [0] even when the branch on the wire is [2].
        self.assertEqual(wire['choice'], bytes.fromhex('31 80 82 01 07 81 01 08 00 00'))
        self.assertEqual(wire['default'], bytes.fromhex('30 80 02 01 05 00 00'))
        self.assertEqual(wire['changed'], bytes.fromhex('30 80 02 01 05 01 01 ff 00 00'))
        self.assertEqual(wire['nr3'], b'\x09\x07\x0375.E-2')
        self.assertEqual(wire['named'], bytes.fromhex('03 03 07 80 80'))
        lines = [f'{name} {data.hex()}' for name, data, _ in cases]
        x690_interop.compare_cer('\n'.join(lines), cases)
        for bad in (lines[1:], [*lines, lines[-1]], [lines[1], *lines[1:]],
                    [*lines[:-1], lines[-1] + '00']):
            with self.assertRaises(ValueError):
                x690_interop.compare_cer('\n'.join(bad), cases)
        # A matching transcript alone is not enough if the abstract value disagrees.
        with self.assertRaisesRegex(ValueError, 'independent CER decoding'):
            x690_interop.compare_cer(lines[0], [('bits-999', wire['bits-999'], cases[1][2])])

    def test_exact_transcript(self):
        refs = x690_interop.answers(True)
        self.assertEqual(len(refs), 17)
        self.assertEqual(len(x690_interop.answers(False)), 15)
        line = 'X690-WIRE negative [02, 02, ff, 7f]'
        sample = {'negative': refs['negative']}
        self.assertEqual(x690_interop.compare(line, sample), 1)
        for bad in ('', line + '\n' + line, line.replace('negative', 'enum'),
                    line.replace('7f', '7e'), line.replace('7f', '7f, 00')):
            with self.assertRaises(ValueError):
                x690_interop.compare(bad, sample)

    def test_both_bundles_present_on_every_platform(self):
        suites = matrix.SUITES | joint.SUITES
        self.assertEqual(len(suites), 20)
        self.assertEqual(sum(suites.values()), 122)
        # v0.35.2 predates the opt-in JIS joint test. Preserve the recorded
        # counts, and require it separately on each current joint route.
        for key, count in (('joint', 6), ('joint-facade', 7), ('joint-secret', 9)):
            self.assertIn('joint::jis_c6225', joint.ROUTES[key])
            suites['x690_' + key.replace('-', '_')] = count
        self.assertEqual(sum(suites.values()), 119)
        self.assertEqual(matrix.ENDPOINTS, joint.ENDPOINTS)
        data = ACCEPTANCE.read_bytes()
        self.assertEqual(platform_report(data, suites, ACCEPTANCE_SHA), 200)
        lines = data.splitlines(keepends=True)
        for marker in (b'\tcer_write_secret\t', b'\tx690_joint_secret\t'):
            line = next(r for r in lines if marker in r)
            for bad in (data.replace(line, b''), data + line, data.replace(line, line.replace(marker, b'\tx\t'))):
                with self.assertRaises(ValueError):
                    platform_report(bad, suites, hashlib.sha256(bad).hexdigest())

    def test_joint_route_rejects_mixed_graphs(self):
        edges = {joint.SHARED: [], joint.BER: [joint.SHARED], joint.DER: [joint.SHARED],
                 joint.CER: [joint.SHARED], 'x690-acceptance': [joint.BER, joint.DER, joint.CER]}
        packages = []
        for name in edges:
            path = ROOT if name == 'x690-acceptance' else ROOT / 'vendor' / name
            packages.append(dict(id=name, name=name, source=None, manifest_path=str(path / 'Cargo.toml')))
        nodes = [dict(id=name, dependencies=deps, features=[]) for name, deps in edges.items()]
        info = {'packages': packages, 'resolve': {'nodes': nodes}}
        joint.graph(info, ROOT, 'joint')
        for i in range(len(nodes)):
            bad = copy.deepcopy(info)
            bad['resolve']['nodes'][i]['dependencies'].append(joint.BER if i < 4 else joint.SHARED)
            with self.assertRaises(ValueError):
                joint.graph(bad, ROOT, 'joint')
        for change in (dict(features=['secret-output']), dict(dependencies=[])):
            bad = copy.deepcopy(info)
            bad['resolve']['nodes'][3].update(change)
            with self.assertRaises(ValueError):
                joint.graph(bad, ROOT, 'joint')
        with self.assertRaises(ValueError):
            joint.graph(info, ROOT, 'joint-facade')

    def test_route_requires_named_cases(self):
        for route, cases in joint.ROUTES.items():
            lines = [f'test {case} ... ok' for case in cases]
            summary = f'test result: ok. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
            joint.passed(route, '\n'.join([*lines, summary]))
            for rows in (lines[:-1], lines + lines[:1], lines + [summary]):
                with self.assertRaises(ValueError):
                    joint.passed(route, '\n'.join([*rows, summary]))


if __name__ == '__main__':
    unittest.main()
