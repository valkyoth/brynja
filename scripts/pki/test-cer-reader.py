"""Lock the CER clause map, public and guarded graphs and retained replay."""
import copy
import hashlib
from pathlib import Path
import re
import tomllib
import unittest

import cer_matrix as matrix

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'assurance/cer-foundation'
CER = ROOT / 'crates/brynja-encoding-cer'
REPORT = FOLDER / 'v0.35.1-platforms.tsv'
PREVIOUS = FOLDER / 'v0.35.0-platforms.tsv'
REPORT_SHA = '53ce7f4bb260c3910dec5d99e655f912a34a04a3ca456b9d5cd764b6e06b036a'
PREVIOUS_SHA = '03ec3539868919ff2d90732ec997beaf43de2967a203dd8bd0d8d5baa25a4d11'
PLATFORMS = {
    'aarch64-apple-darwin': ('native',),
    'aarch64-unknown-linux-musl': ('native', 'qemu-user'),
    'riscv64gc-unknown-linux-gnu': ('native', 'qemu-user'),
    'x86_64-pc-windows-msvc': ('host-cpu-kvm',),
    'x86_64-unknown-linux-gnu': ('native',),
}


def platform_report(data):
    remaining = {(arch, mode, version, name) for arch, modes in PLATFORMS.items()
                 for mode in modes for version in matrix.ENDPOINTS for name in matrix.SUITES}
    lines = data.decode('ascii').splitlines()
    if not lines or lines[0] != 'target\texecution\trust\tsuite\tpassed\texecutable_sha256':
        raise ValueError('wrong CER platform header')
    binaries = {}
    for line in lines[1:]:
        arch, mode, version, name, count, digest = line.split('\t')
        row = (arch, mode, version, name)
        if (row not in remaining or count != str(matrix.SUITES[name])
                or not re.fullmatch('[a-f0-9]{64}', digest)):
            raise ValueError('unexpected, duplicate or incomplete CER platform result')
        remaining.remove(row)
        if binaries.setdefault((arch, version, name), digest) != digest:
            raise ValueError('different native and emulated CER executables')
    if remaining:
        raise ValueError('missing CER platform result')
    if hashlib.sha256(data).hexdigest() != REPORT_SHA:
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
        self.assertIn('JIS C 6225:1979 CEX command and operand tables | ❌ | ❌ |',
                      (CER / 'README.md').read_text())

    def test_codec_boundary(self):
        manifest = tomllib.loads((CER / 'Cargo.toml').read_text())
        self.assertEqual(manifest['features'], {'default': [], 'secret-output': ['dep:brynja-core']})
        self.assertEqual(manifest['dependencies'], {
            matrix.SHARED: {'workspace': True}, matrix.CORE: {'workspace': True, 'optional': True},
        })
        self.assertFalse(manifest.keys() & {'target', 'build-dependencies', 'dev-dependencies'})
        for other in (matrix.SHARED, 'brynja-encoding-ber', 'brynja-encoding-der', 'brynja-pki', 'brynja'):
            self.assertNotIn('brynja-encoding-cer', (ROOT / 'crates' / other / 'Cargo.toml').read_text())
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


if __name__ == '__main__':
    unittest.main()
