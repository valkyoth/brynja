"""Negative controls for the cross-built package replay, no guest needed."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'cryptography/rfc8439_native_replay.py'
replay = runpy.run_path(str(SCRIPT))


class WindowsRfc8439(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = []
        for _, _, name, _ in replay['cells']('x86'):
            path = self.root / name
            path.write_bytes(name.encode('ascii'))
            self.rows.append(replay['digest'](path) + '  ' + name)
        self.write(self.rows)

    def write(self, rows):
        (self.root / 'SHA256SUMS').write_text('\n'.join(rows))

    def trusted(self):
        return replay['digest'](self.root / 'SHA256SUMS')

    def validate(self, mode, target=replay['TARGET']):
        return replay['manifest'](self.root, mode, trusted_digest=self.trusted(), target=target)

    def test_wrong_mode_partial_duplicate_and_path_rejected(self):
        self.assertEqual(len(self.validate('x86')), 6)
        with self.assertRaises(ValueError):
            self.validate('portable')
        for rows in (self.rows[:-1], self.rows + self.rows[:1],
                     [self.rows[0].replace('  ', '  ../'), *self.rows[1:]]):
            self.write(rows)
            with self.assertRaises(ValueError):
                self.validate('x86')

    def test_arm_bundle_is_not_a_windows_or_x86_replay(self):
        arm = replay['ARM']
        cells = list(replay['cells']('neon', arm))
        self.assertEqual([len(row[-1]) for row in cells], [4, 4, 3, 3, 3, 3])
        self.assertTrue(all(not row[2].endswith('.exe') for row in cells))
        with self.assertRaises(ValueError):
            list(replay['cells']('x86', arm))
        with self.assertRaises(ValueError):
            self.validate('portable', arm)
        with (patch('platform.system', return_value='Linux'), patch('platform.machine', return_value='x86_64'),
              self.assertRaisesRegex(ValueError, 'named target')):
            replay['replay'](self.root, 'neon', trusted_digest=self.trusted(), target=arm)

    def test_changed_binary_cannot_be_counted(self):
        target = self.root / self.rows[0].split()[1]
        def run(cmd, **kwargs):
            self.assertEqual(cmd[0].name, target.name)
            self.assertNotEqual(cmd[0].parent, target.parent)
            self.assertEqual(kwargs['cwd'], cmd[0].parent)
            cmd[0].write_bytes(b'changed during test')
            names = next(replay['cells']('x86'))[-1]
            output = self.output(names)
            return subprocess.CompletedProcess(cmd, 0, stdout=output)
        with (patch('platform.system', return_value='Windows'), patch('platform.machine', return_value='AMD64'),
              patch('subprocess.run', side_effect=run) as execute):
            with self.assertRaisesRegex(ValueError, 'during run'):
                replay['replay'](self.root, 'x86', trusted_digest=self.trusted())
            execute.assert_called_once()
            target.write_bytes(b'changed before validation')
            with self.assertRaisesRegex(ValueError, 'missing or changed'):
                replay['replay'](self.root, 'x86', trusted_digest=self.trusted())
            execute.assert_called_once()

    def test_replaced_bundle_or_untrusted_pin_never_starts_process(self):
        trusted = self.trusted()
        name = self.rows[-1].split()[1]
        (self.root / name).write_bytes(b'other fixture')
        self.write([*self.rows[:-1], replay['digest'](self.root / name) + '  ' + name])
        with (patch('platform.system', return_value='Windows'), patch('platform.machine', return_value='AMD64'),
              patch('subprocess.run') as launch):
            for pin in (trusted, '', 'z' * 64):
                with self.assertRaises(ValueError):
                    replay['replay'](self.root, 'x86', trusted_digest=pin)
            launch.assert_not_called()

    def test_changed_last_copy_refused_before_first_launch(self):
        copy = shutil.copyfile
        def stage(src, dest):
            copy(src, dest)
            if src.name == self.rows[-1].split()[1]:
                dest.write_bytes(b'changed while staging')
        with (patch('platform.system', return_value='Windows'), patch('platform.machine', return_value='AMD64'),
              patch('shutil.copyfile', side_effect=stage), patch('subprocess.run') as launch,
              self.assertRaisesRegex(ValueError, 'before run')):
            replay['replay'](self.root, 'x86', trusted_digest=self.trusted())
        launch.assert_not_called()

    def test_cli_requires_pin_and_linked_manifest_is_refused(self):
        result = subprocess.run([sys.executable, '-I', SCRIPT, 'x86', self.root],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('--manifest-sha256', result.stderr)
        path = self.root / 'SHA256SUMS'
        trusted = self.trusted()
        path.rename(self.root / 'original')
        path.symlink_to(self.root / 'original')
        with self.assertRaisesRegex(ValueError, 'invalid manifest'):
            replay['manifest'](self.root, 'x86', trusted_digest=trusted)

    @staticmethod
    def output(names):
        return '\n'.join([*(f'test {name} ... ok' for name in names),
            f'test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s'])

    def test_count_alone_and_filtered_tests_are_not_success(self):
        names = next(replay['cells']('x86'))[-1]
        ok = self.output(names)
        replay['verify_output'](ok, names)
        for bad in (ok.replace('long_record', 'rfc_0'), ok.replace('standalone_native', 'other'),
                    ok.replace('0 filtered out', '1 filtered out'), ok.replace('rfc_1 ... ok', 'rfc_1 ... ignored')):
            with self.assertRaises(ValueError):
                replay['verify_output'](bad, names)

    def test_recorded_package_matrix_has_every_route_and_endpoint(self):
        records = SCRIPT.parents[2] / 'assurance/rfc8439-consumer'
        for filename, target, native in (
                ('windows-x64-msvc', replay['TARGET'], 'x86'),
                ('linux-arm64', replay['ARM'], 'neon'),
                ('apple-arm64', 'aarch64-apple-darwin', 'neon'),
                ('linux-x86_64', 'x86_64-unknown-linux-gnu', 'x86')):
            with self.subTest(target=target):
                header, *rows = (records / (filename + '.tsv')).read_text().splitlines()
                self.assertEqual(header.split('\t'), ['target', 'mode', 'route', 'rust', 'passed', 'executable_sha256'])
                actual = []
                for line in rows:
                    platform, mode, route, rust, count, digest = line.split('\t')
                    self.assertEqual(platform, target)
                    self.assertRegex(digest, r'^[0-9a-f]{64}$')
                    actual.append((mode, route, rust, int(count)))
                self.assertCountEqual(actual, [(mode, route, rust, 2 if mode == 'portable' else
                                                 4 if route == 'leaves' else 3)
                    for mode in ('portable', native) for route in ('leaves', 'brynja-crypto', 'brynja')
                    for rust in ('1.90.0', '1.100.0')])
