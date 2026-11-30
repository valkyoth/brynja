"""Negative controls for stale source evidence and incomplete solver runs."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prime_field_proofs as proofs


class ProofRecord(unittest.TestCase):
    def test_source_change_during_a_successful_solver_run_does_not_issue_digest(self):
        with patch.object(proofs, 'fingerprint', side_effect=['old', 'new']), \
                patch.object(proofs.subprocess, 'run'), patch.object(proofs, 'check_transcript'), \
                patch('builtins.print') as output:
            with self.assertRaisesRegex(ValueError, 'changed during replay'):
                proofs.replay(proofs.ROOT)
            output.assert_not_called()

    def test_edits_additions_removals_and_renames_invalidate_record(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            for name in proofs.LEAVES:
                leaf = root / 'crates' / name
                (leaf / 'src').mkdir(parents=True)
                (leaf / 'src/lib.rs').touch()
                (leaf / 'Cargo.toml').touch()
            module = leaf / 'src/proofs.rs'
            module.write_text('reviewed')
            record = root / proofs.RECORD
            record.parent.mkdir(parents=True)
            record.write_text(proofs.fingerprint(root) + '\n')
            proofs.check_record(root)
            for path in (module, leaf / 'Cargo.toml', root / 'crates/brynja-core/src/lib.rs'):
                with self.subTest(path=path):
                    old = path.read_bytes()
                    path.write_bytes(old + b'x')
                    with self.assertRaises(ValueError):
                        proofs.check_record(root)
                    path.write_bytes(old)
            for new in (leaf / 'src/new.rs', leaf / 'build.rs'):
                new.touch()
                with self.assertRaises(ValueError):
                    proofs.check_record(root)
                new.unlink()
            module.rename(leaf / 'src/different.rs')
            with self.assertRaises(ValueError):
                proofs.check_record(root)
            (leaf / 'src/different.rs').unlink()
            with self.assertRaises(ValueError):
                proofs.check_record(root)

    def test_exact_named_harnesses_versions_and_summary(self):
        log = ('Kani Rust Verifier 0.68.0 (cargo plugin)\nCBMC 6.11.0\n' +
               ''.join(f'Checking harness proofs::{h}...\nVERIFICATION:- SUCCESSFUL\n'
                       for h in sorted(proofs.HARNESSES)) +
               'Complete - 4 successfully verified harnesses, 0 failures, 4 total.')
        proofs.check_transcript(log)
        for bad in ('', log.replace('0.68.0', '0.67.0'), log.replace('6.11.0', '6.10.0'),
                    log.replace('full_width_sum', 'full_width_difference'),
                    log.replace('one_byte_accumulation', 'another_harness'),
                    log.replace('SUCCESSFUL', 'FAILED', 1), log.replace('0 failures', '1 failure'),
                    log.rsplit('\n', 1)[0]):
            with self.assertRaises(ValueError):
                proofs.check_transcript(bad)

    def test_solver_error_is_not_a_replay(self):
        with patch.object(proofs.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'cargo')) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                proofs.replay(proofs.ROOT)
            self.assertIs(run.call_args.kwargs['check'], True)


if __name__ == '__main__':
    unittest.main()
