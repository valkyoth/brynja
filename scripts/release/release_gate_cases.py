"""Gate invocation, ordering, and publication checks for scoped releases."""

import os
import subprocess
from unittest.mock import patch

import release_crates as publisher
import scoped_release as scoped


class ReleaseGateCases:
    def test_invalid_tag_gate_argument_does_not_enter_historical_campaign(self):
        out = subprocess.run(['bash', 'scripts/tag_gate.sh', 'garbage'], cwd=scoped.ROOT,
                             text=True, capture_output=True)
        self.assertEqual(out.returncode, 2)
        self.assertIn('no verification started', out.stderr)
        self.assertNotIn('RUN', out.stdout)

    def test_selector_errors_stop_without_falling_back_to_historical_work(self):
        self.write('bin/python3', '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TRACE"\nexit 9\n')
        (self.root / 'bin/python3').chmod(0o755)
        env = dict(os.environ, PATH=str(self.root / 'bin') + os.pathsep + os.environ['PATH'],
                   TRACE=str(self.root / 'trace'))
        for name, args in (('scripts/checks.sh', []), ('scripts/tag_gate.sh', ['v0.25.3']),
                           ('scripts/release/validate-release-readiness.sh', ['v0.25.3'])):
            self.write('trace', '')
            result = subprocess.run(['bash', str(scoped.ROOT / name), *args], cwd=self.root,
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 9, name)
            self.assertEqual(len((self.root / 'trace').read_text().splitlines()), 1, name)

    def test_gate_list_and_unknown_selection_execute_nothing(self):
        with patch.object(scoped, 'execute') as run:
            scoped.gate('0.25.3', listing=True, root=self.root)
            with self.assertRaisesRegex(ValueError, 'unknown'):
                scoped.gate('0.25.3', 'missing', root=self.root)
        run.assert_not_called()

    def test_ci_executes_only_the_agreed_subset_without_review_authorization(self):
        text = (self.root / scoped.PLAN).read_text().replace('scope="fixture"',
            'scope="fixture"\nci_checks=["second"]')
        self.write(scoped.PLAN, text)
        self.write('security/pentest/v0.25.3.md', 'Status: RETEST REQUIRED\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'explicit CI subset with pending review')
        with patch.object(scoped, 'execute') as run:
            scoped.gate('0.25.3', ci=True, root=self.root)
            self.assertEqual([c.args[0]['id'] for c in run.call_args_list], ['second'])
        with patch.object(scoped, 'execute') as run:
            with self.assertRaises(ValueError):
                scoped.gate('0.25.3', root=self.root)
        run.assert_not_called()

    def test_missing_ci_selection_never_expands_to_the_gate(self):
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, 'CI check selection'):
                scoped.gate('0.25.3', ci=True, root=self.root)
        run.assert_not_called()

    def test_qualification_jobs_remain_explicit_and_commands_preserved(self):
        # The moved job bodies are compared to their frozen GitHub-only tag.
        # This is workflow-text validation, not execution of historical scripts.
        before = scoped.git(scoped.ROOT, 'show', 'v0.25.2:.github/workflows/ci.yml')
        after = (scoped.ROOT / '.github/workflows/qualification.yml').read_text()
        jobs = ('hardened-sha1', 'ordinary-md5', 'macos-resident', 'host', 'rust-version', 'target')
        for index, name in enumerate(jobs):
            def body(text):
                part = text.split(f'  {name}:\n', 1)[1]
                return part.split(f'\n  {jobs[index + 1]}:', 1)[0] if index + 1 < len(jobs) else part
            original = body(before).strip()
            current = body(after).split('\n', 1)[1].strip()  # only new job-level if
            if name == 'rust-version':
                self.assertIn(', 1.100.0, 1.100.1]', current)
                current = current.replace(', 1.100.0, 1.100.1]', ']')
            elif name == 'target':
                self.assertIn('1.100.1', current)
                current = current.replace('1.100.1', '1.99.1')
            self.assertEqual(original, current, name)
        self.assertNotIn('\n  push:', after)
        self.assertNotIn('\n  pull_request:', after)
        routine = (scoped.ROOT / '.github/workflows/ci.yml').read_text()
        self.assertIn('scoped_release.py --ci', routine)
        self.assertIn('cargo audit --file tools/brynja-verify/Cargo.lock --deny warnings', routine)
        for token in ('check-rust-version-matrix', 'run-verification.py', 'needs:', 'continue-on-error'):
            self.assertNotIn(token, routine)

    def test_routine_ci_fetches_locked_workspace_before_offline_checks(self):
        workflow = (scoped.ROOT / '.github/workflows/ci.yml').read_text()

        def validate(text):
            checks_job = text.split('\n  checks:\n', 1)[1].split('\n  audit:', 1)[0]
            commands = [line.strip().removeprefix('run: ')
                        for line in checks_job.splitlines()
                        if line.strip().startswith('run: ')]
            self.assertEqual(commands.count('cargo fetch --locked'), 1)
            self.assertLess(commands.index('rustup show'),
                            commands.index('cargo fetch --locked'))
            self.assertLess(commands.index('cargo fetch --locked'),
                            commands.index('python3 scripts/release/scoped_release.py --ci'))

        validate(workflow)
        fetch = '        run: cargo fetch --locked\n'
        run = '        run: python3 scripts/release/scoped_release.py --ci\n'
        for replacement in ('', '        # run: cargo fetch --locked\n',
                            '        run: cargo fetch\n',
                            '        run: cargo fetch --locked --offline\n',
                            '        run: cargo fetch --locked --manifest-path assurance/hkdf-timing/Cargo.toml\n'):
            with self.subTest(replacement=replacement), self.assertRaises(AssertionError):
                validate(workflow.replace(fetch, replacement))
        with self.assertRaises(AssertionError):
            validate(workflow.replace(fetch, '').replace(run, run + fetch))
        with self.assertRaises(AssertionError):
            validate(workflow.replace(fetch, '').replace('\n  audit:\n', '\n  audit:\n' + fetch))

    def test_pinned_ber_comparison_environment_precedes_component_gate(self):
        workflow = (scoped.ROOT / '.github/workflows/ci.yml').read_text()
        checks = workflow.split('\n  checks:\n', 1)[1].split('\n  audit:', 1)[0]
        steps = [
            'python3 -m venv "$RUNNER_TEMP/ber-interop"',
            '"$RUNNER_TEMP/ber-interop/bin/python3" -m pip --isolated install --no-deps '
            '--only-binary=:all: --require-hashes -r assurance/ber-foundation/requirements-interop.txt',
            'echo "$RUNNER_TEMP/ber-interop/bin" >> "$GITHUB_PATH"',
            'run: python3 scripts/release/scoped_release.py --ci',
        ]
        lines = [line.strip() for line in checks.splitlines()]
        self.assertEqual([line for line in lines if line in steps], steps)

    def test_only_explicit_final_checks_run_no_evidence(self):
        # An unrelated tracker failure/missing receipt must not block this gate.
        self.write('verification/results.json', '{"status":"outdated, failed"}')
        self.git('add', '.')
        self.git('commit', '-qm', 'unrelated evidence metadata')
        with patch.object(scoped, 'execute') as run:
            scoped.gate('0.25.3', root=self.root)
            self.assertEqual([c.args[0]['id'] for c in run.call_args_list], ['first', 'second'])
        with patch.object(scoped, 'execute') as run:
            scoped.gate('0.25.3', 'second', root=self.root)
            self.assertEqual([c.args[0]['id'] for c in run.call_args_list], ['second'])

    def test_failure_stops_without_restarting_completed_work(self):
        with patch.object(scoped, 'execute', side_effect=RuntimeError('failed')) as run:
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                scoped.gate('0.25.3', root=self.root)
            self.assertEqual(run.call_count, 1)

    def test_missing_pentest_and_dirty_candidate_block_before_execution(self):
        self.write('security/pentest/v0.25.3.md', 'Version: v0.25.3\nStatus: RETEST REQUIRED\n')
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, 'clean'):
                scoped.gate('0.25.3', root=self.root)
            self.git('add', '.')
            self.git('commit', '-qm', 'pending review')
            with self.assertRaisesRegex(ValueError, 'Status: PASS'):
                scoped.gate('0.25.3', root=self.root)
        run.assert_not_called()

    def test_version_mismatch_never_falls_back_to_full_campaign(self):
        with self.assertRaisesRegex(ValueError, 'finite'):
            scoped.gate('0.26.0', root=self.root)

    def test_untracked_implementation_blocks_before_execution(self):
        self.write('crates/new-cipher/src/lib.rs', '// uncommitted implementation\n')
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, 'clean'):
                scoped.gate('0.25.3', root=self.root)
        run.assert_not_called()

    def test_staged_implementation_still_requires_commit(self):
        self.write('crates/new-cipher/src/lib.rs', '// staged implementation\n')
        self.git('add', 'crates/new-cipher/src/lib.rs')
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, 'clean'):
                scoped.gate('0.25.3', root=self.root)
        run.assert_not_called()

    def test_deleted_tracked_review_blocks_before_execution(self):
        (self.root / 'security/pentest/v0.25.3.md').unlink()
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, 'clean'):
                scoped.gate('0.25.3', root=self.root)
        run.assert_not_called()

    def test_candidate_change_during_gate_blocks_completion(self):
        with patch.object(scoped, 'execute', side_effect=lambda *a: self.write('changed', 'x')):
            with self.assertRaisesRegex(RuntimeError, 'changed during'):
                scoped.gate('0.25.3', root=self.root)

    def test_publishing_never_runs_gate_tests_or_audit(self):
        with patch.object(publisher, 'run') as run, patch.object(scoped, 'publication') as handoff:
            publisher.run_preflight('0.25.3', dry_run=False, release_tag_at_head=True)
            handoff.assert_called_once_with('0.25.3', dry_run=False, root=publisher.ROOT)
            run.assert_not_called()
            publisher.publish('brynja', dry_run=True, checked_candidate=True)
            run.assert_called_once_with(['cargo', 'publish', '--registry', 'crates-io', '--no-verify', '--locked', '-p', 'brynja'], dry_run=True)
