#!/usr/bin/env python3
"""Release redesign regressions: fake commands and records, no crypto campaigns."""
import copy
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release_crates as publisher
import registry_ownership as ownership
import registry_transport as transport
from registry_publisher_tests import RegistryPublisher
from sbom_reproducibility_tests import ReproducibleSbom
from rfc8439_windows_tests import WindowsRfc8439
import scoped_release as scoped
from release_routing_tests import LegacyFixtureRouting, RegistryOwnership
from release_codec_cases import ReleaseCodecCases
from release_plan_cases import ReleasePlanCases
from release_gate_cases import ReleaseGateCases


class ScopedRelease(ReleaseCodecCases, ReleasePlanCases, ReleaseGateCases, unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='brynja-scoped-release-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.write('release-crates.toml', '[release]\nversion="0.25.3"\n')
        self.write('security/pentest/v0.25.3.md',
                   'Version: v0.25.3\nStatus: PASS\nRetest: PASS\nOpen-Findings: 0\n'
                   'Date: 2026-10-31\nTester: Fixture\nScope: tooling delta only\n')
        self.write(scoped.PLAN, 'schema=1\nversion="0.25.3"\nscope="fixture"\n'
                   '[[checks]]\nid="first"\ncommand=["fixture-first"]\ntimeout_seconds=1\n'
                   '[[checks]]\nid="second"\ncommand=["fixture-second"]\ntimeout_seconds=1\n')
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'commit.gpgsign', 'false')
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        self.head = 'a' * 40
        self.runs = [dict(id=10, workflow_id=1, head_sha=self.head, head_branch='main',
                         event='push', path='.github/workflows/ci.yml', status='completed',
                         conclusion='success')]
        self.checks = [dict(id=i, name=f'Analyze ({language})', head_sha=self.head,
                           app=dict(id=1, slug='github-actions'), status='completed', conclusion='success')
                       for i, language in enumerate(('python', 'c-cpp', 'rust', 'actions'))]

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True)

    def test_version_boundary_preserves_historical_flow(self):
        self.assertFalse(scoped.enabled('v0.25.2'))
        for version in ('v0.25.3', '0.26.0', '1.0.0-rc.1'):
            self.assertTrue(scoped.enabled(version))
        with self.assertRaises(ValueError):
            scoped.enabled('garbage')

    def test_publication_cli_ignores_legacy_evidence_and_never_runs_checks(self):
        plan = dict(version='0.25.3', stage='public', retained_pins=(),
                    crates={'brynja': dict(version='0.25.3', change='code')})
        forbidden = AssertionError('publication must not inspect historical evidence or execute checks')
        with patch('sys.argv', ['release_crates.py', '--version', '0.25.3', '--yes',
                               '--detached-receipts', '/missing/old-receipts.json',
                               '--native-review-sha256', 'obsolete']), \
             patch.object(publisher, 'validate_repository', return_value=plan), \
             patch.object(publisher, 'publish_plan', return_value=('brynja',)), \
             patch.object(publisher, 'require_clean_tree') as clean, \
             patch.object(publisher, 'check_release_tag', return_value=True) as tag, \
             patch.object(publisher, 'evidence_environment', side_effect=forbidden), \
             patch.object(publisher, 'check_evidence', side_effect=forbidden), \
             patch.object(publisher, 'gate_path', side_effect=forbidden), \
             patch.object(scoped, 'gate', side_effect=forbidden), \
             patch.object(scoped, 'publication') as handoff, \
             patch.object(ownership, 'owners', return_value={('user', 1)}), \
             patch.object(ownership, 'inspect', return_value=None), \
             patch.object(transport, 'wait_index'), patch.object(transport, 'upload') as run:
            self.assertEqual(publisher.main(), 0)
            clean.assert_called_once_with(dry_run=False)
            tag.assert_called_once_with('0.25.3', dry_run=False)
            handoff.assert_called_once_with('0.25.3', dry_run=False, root=publisher.ROOT)
            run.assert_called_once_with(
                ['cargo', 'publish', '--registry', 'crates-io', '--no-verify', '--locked', '-p', 'brynja'], publisher.ROOT)

    def test_publication_guards_read_identity_and_ci_not_evidence(self):
        self.write('verification/results.json', '{"status":"unmapped, outdated"}')
        self.git('add', '.')
        self.git('commit', '-qm', 'historical evidence accepted as is')
        self.git('tag', 'v0.25.3')
        head = scoped.git(self.root, 'rev-parse', 'HEAD')
        runs = [{**r, 'head_sha': head} for r in self.runs]
        checks = [{**c, 'head_sha': head} for c in self.checks]
        original_run = subprocess.run
        def guarded_run(command, **kwargs):
            if command == ['git', 'verify-tag', 'v0.25.3']:
                return subprocess.CompletedProcess(command, 0)
            self.assertEqual(command[0], 'git')
            self.assertIn(command[1], ('status', 'show', 'rev-parse'))
            return original_run(command, **kwargs)
        # Real local candidate/report/tag reads; only signature and remote I/O mocked.
        with patch.object(scoped, 'pages', side_effect=[runs, checks]) as pages, \
             patch.object(scoped.subprocess, 'run', side_effect=guarded_run) as run, \
             patch.object(scoped, 'execute', side_effect=AssertionError('no verification')):
            scoped.publication('0.25.3', dry_run=False, root=self.root)
            run.assert_any_call(['git', 'verify-tag', 'v0.25.3'], cwd=self.root, check=True)
            self.assertEqual(pages.call_count, 2)

    def test_publication_pending_review_is_a_clear_error_not_an_upload(self):
        plan = dict(version='0.25.3', stage='public', retained_pins=(),
                    crates={'brynja': dict(version='0.25.3', change='code')})
        with patch('sys.argv', ['release_crates.py', '--yes']), \
             patch.object(publisher, 'validate_repository', return_value=plan), \
             patch.object(publisher, 'publish_plan', return_value=('brynja',)), \
             patch.object(publisher, 'require_clean_tree'), \
             patch.object(publisher, 'check_release_tag', return_value=True), \
             patch.object(scoped, 'publication', side_effect=ValueError('pentest pending')), \
             patch.object(publisher, 'run') as run:
            self.assertEqual(publisher.main(), 1)
            run.assert_not_called()

    def test_dry_run_never_claims_upload_or_prompts(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
             patch('builtins.input', side_effect=AssertionError('no prompt')), \
             patch.object(transport, 'upload', side_effect=AssertionError('no upload')):
            publisher.publish('brynja-core', dry_run=True)
        self.assertIn('cargo publish', output.getvalue())
        self.assertNotIn('Published ', output.getvalue())

    def test_github_requires_success_for_the_exact_commit(self):
        scoped.github_green(self.head, self.runs, self.checks)
        for field, value in [('head_sha', 'b' * 40), ('head_branch', 'other'), ('event', 'pull_request'),
                             ('conclusion', 'failure'), ('status', 'in_progress')]:
            runs = copy.deepcopy(self.runs)
            runs[0][field] = value
            with self.assertRaises(ValueError):
                scoped.github_green(self.head, runs, self.checks)

    def test_latest_failed_rerun_not_hidden_by_old_success(self):
        later = {**self.runs[0], 'run_attempt': 2, 'conclusion': 'failure'}
        with self.assertRaises(ValueError):
            scoped.github_green(self.head, [*self.runs, later], self.checks)
        with self.assertRaises(ValueError):
            scoped.github_green(self.head, [later, *self.runs], self.checks)

    def test_codeql_and_optional_started_workflows_cannot_be_silently_ignored(self):
        with self.assertRaises(ValueError):
            scoped.github_green(self.head, self.runs, self.checks[:-1])
        for conclusion in ('failure', 'cancelled', 'timed_out', 'skipped'):
            checks = copy.deepcopy(self.checks)
            checks[-1]['conclusion'] = conclusion
            with self.assertRaises(ValueError):
                scoped.github_green(self.head, self.runs, checks)
        extra = {**self.runs[0], 'id': 11, 'workflow_id': 2, 'conclusion': 'failure'}
        with self.assertRaises(ValueError):
            scoped.github_green(self.head, [*self.runs, extra], self.checks)

    def test_paginated_statuses_are_all_read(self):
        pages = [{'check_runs': self.checks[:2]}, {'check_runs': self.checks[2:]}]
        with patch.object(subprocess, 'check_output', return_value=json.dumps(pages).encode()):
            self.assertEqual(scoped.pages('fixture', 'check_runs', self.root), self.checks)

    def test_real_fake_command_failures_and_timeout(self):
        for command in (['python3', '-c', 'raise SystemExit(3)'],
                        ['python3', '-c', 'import time; time.sleep(30)']):
            with self.assertRaises((RuntimeError, subprocess.TimeoutExpired)):
                scoped.execute(dict(id='fixture', command=command, timeout_seconds=1), self.root)

    def test_stale_cargo_artifacts_never_reach_direct_or_vector_checks(self):
        stale = self.root / 'stale-target'
        stale.mkdir()
        (stale / 'old-test-binary').touch()
        keys = ('CARGO_TARGET_DIR', 'CARGO_BUILD_TARGET_DIR', 'CARGO_BUILD_DIR', 'CARGO_BUILD_BUILD_DIR')
        probe = ('from pathlib import Path\nimport os,sys\n'
                 f'paths = [Path(os.environ[k]) for k in {keys!r}]\n'
                 'assert paths[0] == paths[1] and paths[2] == paths[3]\n'
                 'assert not any(p.exists() for p in paths)\n'
                 'paths[0].mkdir(); (paths[0]/"binary").touch()\n'
                 'Path("observed").write_text(str(paths[0].parent))\n'
                 'sys.exit(int(sys.argv[1]))\n')
        cargo = self.root / 'cargo'
        cargo.write_text('#!/usr/bin/env python3\n' + probe)
        cargo.chmod(0o700)
        with patch.dict(os.environ, {**dict.fromkeys(keys, str(stale)),
                                     'PATH': str(self.root) + os.pathsep + os.environ['PATH']}):
            scoped.execute(dict(id='direct', command=['cargo', '0'], timeout_seconds=10), self.root)
            first = Path((self.root / 'observed').read_text())
            self.assertFalse(first.exists())
            with self.assertRaises(RuntimeError):
                scoped.execute(dict(id='vector', command=['python3', '-c', probe, '1'],
                                    fresh_cargo_target=True, timeout_seconds=10), self.root)
            second = Path((self.root / 'observed').read_text())
            self.assertNotEqual(first, second)
            self.assertFalse(second.exists())
        self.assertTrue((stale / 'old-test-binary').is_file())
        plan = scoped.load('0.36.0')
        for name in ('cer-writer', 'der-ownership-core', 'der-ownership-adapter', 'prime-field-foundation', 'fixed-limb-foundation', 'chacha20poly1305-vectors', 'poly1305-vectors'):
            self.assertTrue(next(c for c in plan['checks'] if c['id'] == name)['fresh_cargo_target'])


class ReviewBindingTests(unittest.TestCase):
    write = ScopedRelease.write
    git = ScopedRelease.git
    report = 'security/pentest/v0.27.1.md'

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='brynja-review-binding-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'commit.gpgsign', 'false')
        self.write('release-crates.toml', '[release]\nversion="0.27.1"\n')
        self.write('production.rs', '// reviewed candidate\n')
        self.write(scoped.PLAN, 'schema=1\nversion="0.27.1"\nscope="fixture"\n'
                   '[[checks]]\nid="one"\ncommand=["fixture"]\ntimeout_seconds=1\n')
        self.commit('candidate')
        self.reviewed = scoped.git(self.root, 'rev-parse', 'HEAD')
        self.approve()

    def commit(self, message):
        self.git('add', '.')
        self.git('commit', '-qm', message)

    def approve(self, field=None, pending=False):
        self.write(self.report,
                   'Version: v0.27.1\n' +
                   ('Status: RETEST REQUIRED\nRetest: PENDING\n' if pending else 'Status: PASS\nRetest: PASS\n') +
                   'Open-Findings: 0\nDate: 2026-11-05\nTester: Fixture\nScope: candidate\n' +
                   (f'Reviewed-Commit: {self.reviewed}\n' if field is None else field))
        self.commit('review disposition')

    def assert_blocked(self, pattern='Reviewed-Commit'):
        with patch.object(scoped, 'execute') as run:
            with self.assertRaisesRegex(ValueError, pattern):
                scoped.gate('0.27.1', root=self.root)
        run.assert_not_called()

    def test_report_only_commit_allows_finite_gate(self):
        with patch.object(scoped, 'execute') as run:
            scoped.gate('0.27.1', root=self.root)
        self.assertEqual(run.call_count, 1)

    def test_missing_duplicate_and_non_full_commit_are_rejected(self):
        for field in ('', 'Reviewed-Commit: HEAD\n', f'Reviewed-Commit: {self.reviewed[:8]}\n',
                      f'Reviewed-Commit: {self.reviewed}\nReviewed-Commit: {self.reviewed}\n',
                      'Reviewed-Commit: --all\n', 'Reviewed-Commit: ' + 'f' * 40 + '\n'):
            with self.subTest(field=field):
                self.approve(field)
                self.assert_blocked()

    def test_blob_and_annotated_tag_are_not_commits(self):
        blob = scoped.git(self.root, 'rev-parse', 'HEAD:production.rs')
        self.git('tag', '-a', 'review-tag', self.reviewed, '-m', 'not a commit identity')
        tag = scoped.git(self.root, 'rev-parse', 'review-tag')
        for value in (blob, tag):
            with self.subTest(value=value):
                self.approve(f'Reviewed-Commit: {value}\n')
                self.assert_blocked()

    def test_same_tree_unrelated_commit_is_rejected(self):
        tree = scoped.git(self.root, 'rev-parse', f'{self.reviewed}^{{tree}}')
        unrelated = scoped.git(self.root, 'commit-tree', tree, '-m', 'unrelated root')
        self.approve(f'Reviewed-Commit: {unrelated}\n')
        self.assert_blocked('ancestor')

    def test_stale_review_cannot_authorize_production_change(self):
        self.write('production.rs', '// unreviewed code\n')
        self.commit('changed code')
        self.assert_blocked('changed after')

    def test_assurance_ci_docs_and_evidence_changes_also_require_disposition(self):
        for path in ('assurance/new.rs', '.github/workflows/ci.yml', 'docs/new.md',
                     'verification/results.json', 'security/pentest/other.md',
                     ' security/pentest/v0.27.1.md', 'newline\nname'):
            with self.subTest(path=path):
                self.write(path, 'new contents\n')
                self.commit('unreviewed addition')
                self.assert_blocked('changed after')
                (self.root / path).unlink()
                self.commit('restore candidate')
                scoped.candidate('0.27.1', self.root)

    def test_deletion_mode_and_symlink_changes_are_rejected(self):
        source = self.root / 'production.rs'
        source.chmod(0o755)
        self.commit('mode change')
        self.assert_blocked('changed after')
        source.unlink()
        self.commit('deletion')
        self.assert_blocked('changed after')
        source.symlink_to('release-crates.toml')
        self.commit('type change')
        self.assert_blocked('changed after')

    def test_retest_of_new_candidate_restores_authorization(self):
        self.write('production.rs', '// changed and then reviewed\n')
        self.commit('new candidate')
        self.reviewed = scoped.git(self.root, 'rev-parse', 'HEAD')
        self.approve()
        scoped.candidate('0.27.1', self.root)

    def test_pending_inspection_is_not_release_authorization(self):
        self.approve('', pending=True)
        scoped.pentest('0.27.1', self.root, allow_pending=True)
        self.assert_blocked('Status: PASS')
        self.approve('')
        with self.assertRaisesRegex(ValueError, 'Reviewed-Commit'):
            scoped.pentest('0.27.1', self.root, allow_pending=True)

    def test_publication_refuses_stale_review_before_remote_queries(self):
        self.write('production.rs', '// later change\n')
        self.commit('unreviewed production change')
        with patch.object(scoped, 'pages') as pages, self.assertRaisesRegex(ValueError, 'changed after'):
            scoped.publication('0.27.1', dry_run=False, root=self.root)
        pages.assert_not_called()

    def test_moving_head_during_pentest_inspection_is_rejected(self):
        real = scoped.reviewed_commit
        def move(*args):
            real(*args)
            self.write('production.rs', '// concurrently changed\n')
            self.commit('concurrent edit')
        with patch.object(scoped, 'reviewed_commit', side_effect=move):
            self.assert_blocked('changed while')

    def test_head_changed_after_candidate_validation_never_executes_checks(self):
        real = scoped.candidate
        def move(*args):
            real(*args)
            self.write('production.rs', '// concurrent edit\n')
            self.commit('concurrent edit')
        with patch.object(scoped, 'candidate', side_effect=move), \
             patch.object(scoped, 'execute') as run, \
             self.assertRaisesRegex(RuntimeError, 'changed during review'):
            scoped.gate('0.27.1', root=self.root)
        run.assert_not_called()

    def test_head_changed_after_candidate_validation_blocks_publication(self):
        real = scoped.candidate
        def move(*args):
            real(*args)
            self.write('production.rs', '// concurrent edit\n')
            self.commit('concurrent edit')
        with patch.object(scoped, 'candidate', side_effect=move), \
             patch.object(scoped, 'pages') as pages, \
             self.assertRaisesRegex(RuntimeError, 'changed during review'):
            scoped.publication('0.27.1', dry_run=False, root=self.root)
        pages.assert_not_called()

    def test_worktree_changed_during_remote_checks_blocks_handoff(self):
        self.git('tag', 'v0.27.1')
        real_run = subprocess.run
        def allow_fixture_tag(command, *args, **kwargs):
            if command == ['git', 'verify-tag', 'v0.27.1']:
                return subprocess.CompletedProcess(command, 0)
            return real_run(command, *args, **kwargs)
        def remote(*args):
            self.write('production.rs', '// changed while waiting for GitHub\n')
            return []
        with patch.object(scoped.subprocess, 'run', side_effect=allow_fixture_tag), \
             patch.object(scoped, 'pages', side_effect=remote), \
             patch.object(scoped, 'github_green'), \
             self.assertRaisesRegex(RuntimeError, 'changed during publication'):
            scoped.publication('0.27.1', dry_run=False, root=self.root)


if __name__ == '__main__':
    unittest.main()
