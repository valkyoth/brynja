"""Reject substituted archive-consumer graphs even when their crate names match."""
from pathlib import Path
import unittest

from math_archive import require_archive_graph


class ArchiveGraph(unittest.TestCase):
    def test_only_expected_manifests_and_sources(self):
        for consumer, leaf in [('fixed-limb-consumer', 'brynja-math-fixed'),
                               ('prime-field-consumer', 'brynja-math-prime-field')]:
            with self.subTest(consumer=consumer):
                self.require_exact_manifests(consumer, leaf)

    def require_exact_manifests(self, consumer, leaf):
        paths = {name: Path('/archives') / name / 'Cargo.toml' for name in (consumer, leaf, 'brynja-core')}
        rows = [dict(name=name, manifest_path=str(path), source=None) for name, path in paths.items()]
        require_archive_graph({'packages': rows}, paths)
        for i, row in enumerate(rows):
            for changed in [rows[:i] + rows[i+1:], rows + [row],
                            rows[:i] + [dict(row, source='registry+unexpected')] + rows[i+1:],
                            rows[:i] + [dict(row, manifest_path='/checkout/Cargo.toml')] + rows[i+1:],
                            rows[:i] + [dict(row, name='unapproved')] + rows[i+1:]]:
                with self.subTest(i=i, changed=changed), self.assertRaises(ValueError):
                    require_archive_graph({'packages': changed}, paths)


if __name__ == '__main__':
    unittest.main()
