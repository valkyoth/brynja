"""Negative controls for the Windows package-consumer replay, no guest needed."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'cryptography/rfc8439_windows_replay.py'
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

    def test_wrong_mode_partial_duplicate_and_path_rejected(self):
        validate = replay['manifest']
        self.assertEqual(len(validate(self.root, 'x86')), 6)
        with self.assertRaises(ValueError):
            validate(self.root, 'portable')
        for rows in (self.rows[:-1], self.rows + self.rows[:1],
                     [self.rows[0].replace('  ', '  ../'), *self.rows[1:]]):
            self.write(rows)
            with self.assertRaises(ValueError):
                validate(self.root, 'x86')

    def test_changed_binary_cannot_be_counted(self):
        target = self.root / self.rows[0].split()[1]
        def run(cmd, **kwargs):
            self.assertEqual(cmd[0], target)
            target.write_bytes(b'changed during test')
            names = next(replay['cells']('x86'))[-1]
            output = self.output(names)
            return subprocess.CompletedProcess(cmd, 0, stdout=output)
        with (patch('platform.system', return_value='Windows'), patch('platform.machine', return_value='AMD64'),
              patch('subprocess.run', side_effect=run) as execute):
            with self.assertRaisesRegex(ValueError, 'during run'):
                replay['replay'](self.root, 'x86')
            execute.assert_called_once()
            with self.assertRaisesRegex(ValueError, 'missing or changed'):
                replay['replay'](self.root, 'x86')
            execute.assert_called_once()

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
