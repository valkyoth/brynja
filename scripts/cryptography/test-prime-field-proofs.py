"""Negative controls for stale source evidence and incomplete solver runs."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prime_field_proofs as proofs


def workspace(root):
    (root / 'Cargo.toml').write_text(
        '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n'
        '[workspace.package]\nedition = "2024"\n[workspace.dependencies]\n'
        'brynja-core = { path = "crates/brynja-core", version = "=0.1.0" }\n')
    (root / 'rust-toolchain.toml').write_bytes((proofs.ROOT / 'rust-toolchain.toml').read_bytes())
    for name in proofs.LEAVES:
        leaf = root / 'crates' / name
        (leaf / 'src').mkdir(parents=True)
        (leaf / 'src/lib.rs').touch()
        manifest = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition.workspace = true\n'
        if name == proofs.LEAVES[-1]:
            manifest += '[dependencies]\nbrynja-core.workspace = true\n'
        (leaf / 'Cargo.toml').write_text(manifest)
    subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=root, check=True)
    record = root / proofs.RECORD
    record.parent.mkdir(parents=True)
    record.write_text(proofs.fingerprint(root) + '\n')
    return leaf


class ProofRecord(unittest.TestCase):
    def test_source_change_during_a_successful_solver_run_does_not_issue_digest(self):
        with patch.object(proofs, 'fingerprint', side_effect=['old', 'new']), patch.object(proofs, 'check_resolved_graph'), \
                patch.object(proofs.subprocess, 'run'), patch.object(proofs, 'check_transcript'), \
                patch('builtins.print') as output:
            with self.assertRaisesRegex(ValueError, 'changed during replay'):
                proofs.replay(proofs.ROOT)
            output.assert_not_called()

    def test_edits_additions_removals_and_renames_invalidate_record(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            leaf = workspace(root)
            module = leaf / 'src/proofs.rs'
            module.write_text('reviewed')
            record = root / proofs.RECORD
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
               'Complete - 6 successfully verified harnesses, 0 failures, 6 total.')
        proofs.check_transcript(log)
        for bad in ('', log.replace('0.68.0', '0.67.0'), log.replace('6.11.0', '6.10.0'),
                    log.replace('full_width_sum', 'full_width_difference'),
                    log.replace('one_byte_accumulation', 'another_harness'),
                    log.replace('SUCCESSFUL', 'FAILED', 1), log.replace('0 failures', '1 failure'),
                    log.replace('scalar_reduction_bit_step', 'wrong_step'),
                    log.replace('exact_scalar_import', 'exact_canonical_import'),
                    log.replace('6 total.', '4 total.'), log.rsplit('\n', 1)[0]):
            with self.assertRaises(ValueError):
                proofs.check_transcript(bad)

    def test_workspace_and_lock_resolution_and_toolchain_are_bound(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            workspace(root)
            proofs.check_record(root)
            for filename, old, new in (
                ('Cargo.toml', 'crates/brynja-core', 'different/core'),
                ('Cargo.toml', '=0.1.0', '=0.2.0'),
                ('Cargo.toml', '"2024"', '"2021"'),
                ('Cargo.toml', 'resolver = "3"', 'resolver = "2"'),
                ('Cargo.toml', '[workspace.dependencies]',
                 '[workspace.dependencies]\ncore_alias = { package = "brynja-core", path = "crates/brynja-core" }'),
                ('Cargo.toml', '[workspace.package]', '[workspace.lints.rust]\nunsafe_code = "deny"\n[workspace.package]'),
                ('Cargo.lock', 'version = "0.1.0"', 'version = "0.1.1"'),
                ('Cargo.lock', 'dependencies = [', 'dependencies = [\n "other",'),
                ('rust-toolchain.toml', 'minimal', 'default'),
            ):
                with self.subTest(filename=filename, change=new):
                    path = root / filename
                    original = path.read_text()
                    self.assertIn(old, original)
                    path.write_text(original.replace(old, new, 1))
                    with self.assertRaises(ValueError):
                        proofs.check_record(root)
                    path.write_text(original)
            config_dir = root / '.cargo'
            config_dir.mkdir()
            for name in ('config', 'config.toml'):
                path = config_dir / name
                path.write_text('[net]\noffline = true\n')
                with self.assertRaises(ValueError):
                    proofs.check_record(root)
                path.write_text('include = ["extra.toml"]\n')
                with self.assertRaisesRegex(ValueError, 'included Cargo configuration'):
                    proofs.fingerprint(root)
                path.unlink()
            proofs.check_record(root)

    def test_unrelated_facade_version_does_not_stale_proofs(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            workspace(root)
            facade = root / 'crates/facade'
            (facade / 'src').mkdir(parents=True)
            (facade / 'src/lib.rs').touch()
            for version in ('0.33.0', '0.33.1'):
                (facade / 'Cargo.toml').write_text(f'[package]\nname="facade"\nversion="{version}"\nedition="2024"\n')
                workspace_file = root / 'Cargo.toml'
                original = workspace_file.read_text()
                workspace_file.write_text(original + f'facade = {{path="crates/facade", version="={version}"}}\n')
                subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=root, check=True)
                proofs.check_record(root)
                workspace_file.write_text(original)

    def test_unhashed_local_core_cannot_be_blessed_on_replay(self):
        with TemporaryDirectory() as temp:
            root = Path(temp) / 'workspace'
            root.mkdir()
            leaf = workspace(root)
            other = root.parent / 'other'
            (other / 'src').mkdir(parents=True)
            (other / 'src/lib.rs').touch()
            (other / 'Cargo.toml').write_text('[package]\nname="brynja-core"\nversion="0.2.0"\nedition="2024"\n')
            manifest = leaf / 'Cargo.toml'
            manifest.write_text(manifest.read_text().replace('brynja-core.workspace = true',
                                'brynja-core = { path = "../../../other" }'))
            subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                proofs.fingerprint(root)
            # Even a manually matching source record must not authorize this
            # graph, either during routine CI or when asking for a new digest.
            with patch.object(proofs, 'fingerprint', return_value=(root / proofs.RECORD).read_text().strip()):
                for check in (proofs.check_record, proofs.replay):
                    with self.subTest(check=check.__name__), self.assertRaisesRegex(
                            ValueError, 'outside the reviewed field graph'):
                        check(root)

    def test_solver_error_is_not_a_replay(self):
        with patch.object(proofs, 'check_resolved_graph'), \
                patch.object(proofs.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'cargo')) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                proofs.replay(proofs.ROOT)
            self.assertIs(run.call_args.kwargs['check'], True)


if __name__ == '__main__':
    unittest.main()
