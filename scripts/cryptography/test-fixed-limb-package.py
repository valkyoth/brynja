"""Reject substituted archive-consumer graphs even when their crate names match."""
from pathlib import Path
import runpy
import unittest

check = runpy.run_path(str(Path(__file__).with_name('check-fixed-limb-package.py')))['require_archive_graph']


class ArchiveGraph(unittest.TestCase):
    def test_only_expected_manifests_and_sources(self):
        paths = {name: Path('/archives') / name / 'Cargo.toml'
                 for name in ('fixed-limb-consumer', 'brynja-math-fixed', 'brynja-core')}
        rows = [dict(name=name, manifest_path=str(path), source=None) for name, path in paths.items()]
        check({'packages': rows}, paths)
        for i, row in enumerate(rows):
            for changed in [rows[:i] + rows[i+1:], rows + [row],
                            rows[:i] + [dict(row, source='registry+unexpected')] + rows[i+1:],
                            rows[:i] + [dict(row, manifest_path='/checkout/Cargo.toml')] + rows[i+1:],
                            rows[:i] + [dict(row, name='unapproved')] + rows[i+1:]]:
                with self.subTest(i=i, changed=changed), self.assertRaises(ValueError):
                    check({'packages': changed}, paths)


if __name__ == '__main__':
    unittest.main()
