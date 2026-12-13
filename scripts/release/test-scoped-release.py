#!/usr/bin/env python3
"""Release redesign regressions: fake commands and records, no crypto campaigns."""
import copy
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import release_crates as publisher
import release_policy
import registry_ownership as ownership
import registry_sequence as sequence
import registry_transport as transport
from registry_publisher_tests import RegistryPublisher
from sbom_reproducibility_tests import ReproducibleSbom
from rfc8439_windows_tests import WindowsRfc8439
import scoped_release as scoped


class LegacyFixtureRouting(unittest.TestCase):
    def test_native_fixture_metadata_edits_still_require_review(self):
        root = scoped.ROOT
        policy = runpy.run_path(str(root / 'scripts/legacy-hash/legacy_final_acceptance.py'))
        check, read = policy['validate_native'], policy['read']
        check(root)
        for family in ('sha1', 'md5'):
            for name in ('Cargo.toml', 'Cargo.lock'):
                path = f'assurance/{family}-cpu-public-api/{name}'
                def changed(root, requested):
                    data = read(root, requested)
                    return data + '\n# unreviewed edit\n' if requested == path else data
                with self.subTest(path=path), patch.dict(check.__globals__, read=changed):
                    with self.assertRaisesRegex(ValueError, 'reopen evidence: ' + path):
                        check(root)

    def test_version_bumps_leave_frozen_inputs_and_use_current_manifest(self):
        root = scoped.ROOT
        frozen = tomllib.loads((root / 'scripts/legacy-hash/frozen-v02420.toml').read_text())
        self.assertEqual(frozen['baseline'], 'v0.24.20')
        for path, digest in frozen['files'].items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((root / path).read_bytes()).hexdigest(), digest)
        base = root / 'assurance/legacy-hash-final'
        final = tomllib.loads((base / 'Cargo.toml').read_text())
        edge = final['dependencies']['brynja-legacy-hash-public-api-fixture']
        self.assertEqual((base / edge['path']).resolve(), root / 'assurance/legacy-hash-public-api/current')

    def test_current_consumer_tracks_leaf_pins_but_not_new_features_or_sources(self):
        root = scoped.ROOT
        validator = runpy.run_path(str(root / 'scripts/legacy-hash/legacy_acceptance.py'))
        base = root / validator['FIXTURE']
        frozen = tomllib.loads((base / 'Cargo.toml').read_text())
        current = tomllib.loads((base / 'current/Cargo.toml').read_text())
        leaves = {f'crates/{name}/Cargo.toml' for name in frozen['dependencies']}
        loaded = {path: (root / path).read_bytes() for path in leaves}
        check = validator['validate_current_manifest']
        check(loaded, frozen, current)
        name = 'brynja-legacy-md5'
        for key, value in [('version', '=99.0.0'), ('default-features', True), ('path', '/other')]:
            altered = copy.deepcopy(current)
            altered['dependencies'][name][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(loaded, frozen, altered)


class RegistryOwnership(unittest.TestCase):
    def test_first_upload_rejects_existing_names_and_resume_requires_indexed_owner(self):
        rows = {'retained_pins': (), 'crates': {'leaf': {'change': 'initial', 'publish': True, 'version': '0.1.0'}}}
        users = {'users': [{'kind': 'user', 'id': 17}]}
        entry = {'crate': 'leaf', 'num': '0.1.0', 'yanked': False}
        api = {'brynja/owners': users, 'leaf/owners': users}
        with patch.object(ownership, 'lookup', side_effect=api.get):
            trusted, active = sequence.reconcile(rows, ['leaf'], ['leaf'])
            self.assertFalse(active)
            self.assertEqual(trusted, {('user', 17)})
            api['leaf'] = {}  # Any existing name is a collision, even without this version.
            with self.assertRaises(ValueError):
                sequence.reconcile(rows, ['leaf'], ['leaf'])
            with self.assertRaises(ValueError):
                sequence.reconcile(rows, ['leaf'], [])
            api['leaf/0.1.0'] = {'version': entry}
            self.assertEqual(sequence.reconcile(rows, ['leaf'], []), (trusted, {'leaf': entry}))
            for key, value in [('crate', 'other'), ('num', '0.2.0'), ('yanked', True)]:
                with patch.dict(entry, {key: value}), self.assertRaises(ValueError):
                    ownership.indexed('leaf', '0.1.0', trusted)
            for bad in (None, {'users': []}, {'users': [{'kind': 'user', 'id': 18}]},
                        {'users': [{'kind': 'team', 'id': 17}]}, {'users': [{'id': 17}]}):
                with patch.dict(api, {'leaf/owners': bad}), self.assertRaises(ValueError):
                    sequence.reconcile(rows, ['leaf'], [])

    def test_retained_codec_dependency_must_be_owned_and_active_before_any_upload(self):
        packages = {
            'pki': {'dependencies': [{'name': 'der'}, {'name': 'other', 'kind': 'dev'}]},
            'der': {'dependencies': [{'name': 'asn1', 'optional': True}, {'name': 'external'}]},
            'asn1': {'dependencies': [{'name': 'core', 'kind': 'build'}]},
            'core': {'dependencies': []}, 'other': {'dependencies': []},
        }
        selected = ('der', 'pki')
        pins = release_policy.retained_pins(packages, selected)
        self.assertEqual(pins, ('asn1', 'core'))
        self.assertEqual(release_policy.retained_pins(packages, ()), ())
        plan = {'retained_pins': pins, 'crates': {
            name: {'version': '0.1.0', 'change': 'initial' if name in selected else 'unchanged'}
            for name in packages}}
        trusted = {'users': [{'kind': 'user', 'id': 17}]}
        api = {'brynja/owners': trusted}
        for name in pins:
            api[name + '/owners'] = trusted
            api[name + '/0.1.0'] = {'version': {'crate': name, 'num': '0.1.0', 'yanked': False}}
        with patch.object(ownership, 'lookup', side_effect=api.get):
            self.assertEqual(sequence.reconcile(plan, selected, selected), ({('user', 17)}, {}))
            for key, value in (
                ('asn1/owners', {'users': [{'kind': 'user', 'id': 18}]}),
                ('core/owners', {'users': []}),
                ('asn1/0.1.0', None),
                ('asn1/0.1.0', {'version': {'crate': 'asn1', 'num': '0.1.0', 'yanked': True}}),
                ('core/0.1.0', {'version': {'crate': 'core', 'num': '0.1.1', 'yanked': False}}),
            ):
                with self.subTest(key=key), patch.dict(api, {key: value}):
                    for status in (False, True):
                        with self.assertRaisesRegex(ValueError, 'ownership|registry owners'):
                            sequence.sequence(plan, selected, selected, self.fail, status=status)

    def test_network_failure_is_not_an_available_name(self):
        from urllib.error import HTTPError
        for code in (403, 429, 503):
            with patch.object(transport, 'delay'), patch.object(transport, 'urlopen', side_effect=HTTPError('url', code, '', {}, None)):
                with self.assertRaises(HTTPError):
                    ownership.available('leaf')
        for body in (b'null', b'[]', b'invalid'):
            with patch.object(transport, 'urlopen', return_value=io.BytesIO(body)):
                with self.assertRaises(ValueError):
                    ownership.available('leaf')

    def test_only_a_just_uploaded_name_can_bootstrap_with_one_trusted_uploader(self):
        trusted = {('user', 11), ('user', 12), ('team', 13)}
        version = {'version': {'crate': 'leaf', 'num': '0.1.0', 'yanked': False}}
        with patch.object(ownership, 'lookup', return_value=version):
            for current in (trusted, {('user', 11)}, {('team', 13)}, {('user', 12), ('user', 11)},
                            {('user', 11), ('user', 14)}, {('user', 14)}, set()):
                for fresh in (False, True):
                    with self.subTest(current=current, fresh=fresh), patch.object(ownership, 'owners', return_value=current):
                        if current == trusted or (fresh and current == {('user', 11)}):
                            ownership.indexed('leaf', '0.1.0', trusted, just_uploaded=fresh)
                        else:
                            with self.assertRaises(ValueError):
                                ownership.indexed('leaf', '0.1.0', trusted, just_uploaded=fresh)

    def test_owner_change_after_first_upload_stops_before_dependent(self):
        plan = {'stage': 'public', 'version': '0.30.6', 'retained_pins': (), 'crates': {
            'leaf': {'publish': True, 'change': 'initial', 'version': '0.1.0'},
            'brynja': {'publish': True, 'change': 'minor', 'version': '0.30.6'}}}
        api = {'brynja/owners': {'users': [{'kind': 'user', 'id': 17}]},
               'leaf/owners': {'users': [{'kind': 'user', 'id': 18}]}}
        def uploaded(name, **kwargs):
            if name == 'leaf':
                api['leaf/0.1.0'] = {'version': {'crate': 'leaf', 'num': '0.1.0', 'yanked': False,
                                                  'created_at': '2026-01-01T00:00:00Z'}}
        with contextlib.ExitStack() as ctx:
            ctx.enter_context(patch('sys.argv', ['release_crates.py', '--yes']))
            ctx.enter_context(patch.object(publisher, 'validate_repository', return_value=plan))
            ctx.enter_context(patch.object(publisher, 'publish_plan', return_value=('leaf', 'brynja')))
            for name in ('require_clean_tree', 'check_release_tag', 'run_preflight'):
                ctx.enter_context(patch.object(publisher, name))
            ctx.enter_context(patch.object(transport, 'wait_index'))
            ctx.enter_context(patch.object(sequence, 'package_checksum', return_value='a' * 64))
            ctx.enter_context(patch.object(transport, 'delay'))
            publish = ctx.enter_context(patch.object(publisher, 'publish', side_effect=uploaded))
            lookup = ctx.enter_context(patch.object(ownership, 'lookup', side_effect=api.get))
            ctx.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stderr = ctx.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(publisher.main(), 1)
            self.assertIn('cannot confirm project ownership', stderr.getvalue())
            publish.assert_called_once_with('leaf', dry_run=False, checked_candidate=True)
            self.assertEqual([c.args[0] for c in lookup.call_args_list].count('leaf'), 2)
            # A confirmed first upload with only the trusted individual must not
            # strand the dependent when the project also has a team owner.
            api['brynja/owners']['users'].append({'kind': 'team', 'id': 19})
            api['leaf/owners'] = {'users': [{'kind': 'user', 'id': 17}]}
            del api['leaf/0.1.0']
            publish.reset_mock()
            self.assertEqual(publisher.main(), 0)
            self.assertEqual([c.args[0] for c in publish.call_args_list], ['leaf', 'brynja'])
            with patch('sys.argv', ['release_crates.py', '--yes', '--start-at', 'brynja']):
                publish.reset_mock()
                self.assertEqual(publisher.main(), 1)
                publish.assert_not_called()
                api['leaf/owners'] = api['brynja/owners']
                self.assertEqual(publisher.main(), 0)
                publish.assert_called_once_with('brynja', dry_run=False, checked_candidate=True)


class ScopedRelease(unittest.TestCase):
    def test_poly1305_native_records_require_each_artifact_and_current_inputs(self):
        scripts = scoped.ROOT / 'scripts/cryptography'
        with patch.object(sys, 'path', [str(scripts), *sys.path]):
            gate = runpy.run_path(str(scripts / 'check-poly1305-native-record.py'))
        record = gate['RECORD'].read_text()
        source = gate['source_digest'](scoped.ROOT)
        def validate(record, source):
            gate['validate'](record, source, '0.34.8')
        gate['validate'](record, '920eb6d55651d5826324cd3690748be9b9e9f1d99613ea88208ecc13f2d99c18', '0.34.7')
        gate['validate'](record, '364d1e7c249aae6f51efaad9041660be29b2bc7056a2b2cd8af3098bb0b96397', '0.34.6')
        # Preserve the tagged inputs as well as the reviewed DER-only helper change.
        gate['validate'](record, 'dc5ecf397574d87f0de587dfad7451833096908f2e44081c94a5f2b3203425af', '0.34.5')
        gate['validate'](record, 'e8d400c93924bf2c831e7b64cc8964d5aa3c33e1ad5a5f0d1150211dd3f99fd0', '0.34.4')
        gate['validate'](record, '959c858a4c0792d33b7f8af53a504bba87e1e70c36f2edca587c64955674960b', '0.34.3')
        gate['validate'](record, 'f300961417ff63be0c8a50009d8df58c166b7cde65bfbaac5ecd75904f997365', '0.34.2')
        gate['validate'](record, 'bc8e3562d620a3c0fe1700add745e796f9c3fe6b148daf6b4a392c42634d0066', '0.34.2')
        gate['validate'](record, '5e1837ae0296b771e20b3257f67c29246518091101625d3083295967d4cf010e', '0.34.1')
        gate['validate'](record, 'ae905d30d558c0be334730700c86d5ddf9bf126640a20a78f219469dd63c59ca', '0.34.0')
        gate['validate'](record, '79fc146160a8bc0f5c805c39cf16c77d02142ba59c00c7d913fa91c3265e04c2', '0.33.2')
        gate['validate'](record, 'b4923bd3e22acc8c3efddea2e7a75e23c656b516f6efa3442fdaa9089b0ea184', '0.33.1')
        validate(record, source)
        old = 'c689dd0beb6347fcde2eef3ef9542e8b95fe8b3efe7894b519ff59c280392a69'
        gate['validate'](record, old, '0.31.3')
        prior = '278ab70c85387edc5c384d45761fc048cedae0c99b6b912c80e1ebcd56f9c6ec'
        gate['validate'](record, prior, '0.32.0')
        montgomery = '7b255622f086cd6651e84dfa249d89e95039f355e0b5c7edeaef25f0ecd45b20'
        gate['validate'](record, montgomery, '0.32.1')
        exponent = 'b6b8b609341b33c56f21e18243f7403273f2a394902026ed7928cce13fbc5439'
        gate['validate'](record, exponent, '0.32.2')
        for digest, release in [(old, '0.32.0'), (source, '0.31.3'), (source, '0.32.0'),
                                (prior, '0.32.1'), (source, '0.32.1'),
                                (montgomery, '0.32.2'), (source, '0.32.2'), (exponent, '0.33.0'),
                                (source, '0.33.0'), (source, '0.33.1'), (source, '0.33.2'), (source, '0.34.0'),
                                (source, '0.34.1'), (source, '0.34.2')]:
            with self.assertRaisesRegex(ValueError, 'inputs changed'):
                gate['validate'](record, digest, release)
        lines = record.splitlines()
        controls = [row for row in lines if row.startswith('no-avx2\t')]
        self.assertEqual(len(controls), 2)
        for control, wrong in (controls, controls[::-1]):
            mislabeled = control.rsplit('\t', 1)[0] + '\t' + wrong.split()[-1]
            with self.assertRaisesRegex(ValueError, 'same-binary'):
                validate(record.replace(control, mislabeled), source)
        for row in lines[1:]:
            for bad in ('\n'.join(line for line in lines if line != row), record + row,
                        record.replace(row.split()[2], 'invalid'),
                        record.replace(row.split()[2], row.split()[3])):
                with self.assertRaises(ValueError):
                    validate(bad, source)
        real_read = Path.read_bytes
        for name in ('Cargo.lock', 'poly1305_field.rs', 'poly1305_rvv/kernel.rs', 'paired_api.rs',
                     'neon_vectors.rs', 'scripts/hkdf/check-hkdf-public-api.py'):
            with patch.object(Path, 'read_bytes', lambda p: real_read(p) + (b'!' if p.as_posix().endswith(name) else b'')):
                with self.assertRaisesRegex(ValueError, 'inputs changed'):
                    validate(record, gate['source_digest'](scoped.ROOT))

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

    def test_field_gate_requires_the_proof_source_check_without_launching_kani(self):
        gate = scoped.ROOT / 'scripts/cryptography/check-prime-field.py'
        with patch.object(subprocess, 'run') as run:
            runpy.run_path(str(gate), run_name='__main__')
            calls = [entry for entry in run.call_args_list if Path(entry.args[0][1]).name == 'prime_field_proofs.py']
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].args[0][2:], [])
            self.assertIs(calls[0].kwargs['check'], True)
        def reject_source(command, **_kwargs):
            if Path(command[1]).name == 'prime_field_proofs.py':
                raise subprocess.CalledProcessError(1, command)
        with patch.object(subprocess, 'run', side_effect=reject_source), self.assertRaises(subprocess.CalledProcessError):
            runpy.run_path(str(gate), run_name='__main__')

    def test_der_archive_requires_proof_sources_and_registers_both_exact_harnesses(self):
        root = scoped.ROOT
        registry = tomllib.loads((root / 'verification/checks.toml').read_text())
        row, = (c for c in registry['checks'] if c['component'] == 'der' and c['id'] == 'basic-normalization-proofs')
        names = ['asn1::basic::proofs::two_octet_budget_and_normalization',
                 'asn1::basic::proofs::three_octet_signed_and_unsigned_normalization']
        self.assertEqual(row['command'], ['cargo', '+1.90.0', 'kani', '-p', 'brynja-encoding-der',
                                         '--output-format', 'terse', '--exact',
                                         '--harness', names[0], '--harness', names[1]])
        self.assertEqual(row['success']['unique_lines'], ['Complete - 2 successfully verified harnesses, 0 failures, 2 total.'])
        self.assertTrue(set(names) <= set(row['success']['contains']))
        gate = root / 'scripts/pki/check-der-consumer.py'
        with patch.object(sys, 'path', [str(gate.parent), *sys.path]), patch.object(sys, 'argv', [str(gate)]):
            import asn1_value_policy
            with patch.object(asn1_value_policy, 'validate', side_effect=ValueError('proof changed')) as check:
                with self.assertRaisesRegex(ValueError, 'proof changed'):
                    runpy.run_path(str(gate), run_name='__main__')
                check.assert_called_once_with(root)

    def test_der_ownership_requires_the_expected_test_population(self):
        gate = scoped.ROOT / 'scripts/pki/check-der-ownership.py'
        with patch.object(sys, 'path', [str(gate.parent), *sys.path]):
            verify = runpy.run_path(str(gate))['verify']
        core = 'test tests::probe_clears_on_success_and_failure ... ok'
        adapter = 'test tests::explicit_adapter_handoff_preserves_independent_ownership ... ok'

        def result(n):
            return f'test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s'

        verify('\n'.join([core, result(1), result(0)]), False)
        verify('\n'.join([adapter, core, result(2), result(0)]), True)
        for enabled, lines in (
            (False, [result(0)]), (True, [core, result(1)]), (False, [core, adapter, result(2)]),
            (True, [core, core, result(2)]), (True, [core, adapter.replace('ok', 'ignored'), result(2)]),
            (True, [core, adapter.replace('ownership', 'ownership_copy'), result(2)]),
            (True, [core, adapter, result(1)]), (True, [core, adapter, result(2), result(2)]),
        ):
            with self.subTest(enabled=enabled, lines=lines), self.assertRaises(ValueError):
                verify('\n'.join(lines), enabled)

    def test_der_standalone_lock_is_exact_and_local(self):
        gate = scoped.ROOT / 'scripts/pki/check-der-consumer.py'
        with patch.object(sys, 'path', [str(gate.parent), *sys.path]):
            check = runpy.run_path(str(gate))['check_standalone_lock']
        versions = {'brynja-encoding-der': '0.1.0', 'brynja-core': '0.11.0'}
        der, core = (dict(name=k, version=v) for k, v in versions.items())
        check({'package': [core, der]}, versions)
        for rows in ([der], [der, core, core], [der, dict(core, version='0.11.1')],
                     [der, dict(core, source='registry+example')], [core, dict(der, source='git+example')]):
            with self.assertRaisesRegex(ValueError, 'standalone DER lock'):
                check({'package': rows}, versions)

    def test_der_progress_keeps_the_inventory_and_actual_archive_witnesses(self):
        root = scoped.ROOT
        with patch.object(sys, 'path', [str(root / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        directory = root / 'assurance/der-foundation'
        records = tomllib.loads((directory / 'v0.34.3.toml').read_text())
        tags = (directory / 'consumer/src/universal-tags.md').read_text()
        names = progress.validate(records, tags)
        lines = [f'test {name} ... ok' for name in sorted(names)]
        progress.require_passes(names, lines)
        for marker in (' ... ignored', '_copy ... ok', ' ... FAILED'):
            with self.assertRaisesRegex(ValueError, 'missing packaged'):
                progress.require_passes(names, [lines[0].removesuffix(' ... ok') + marker, *lines[1:]])
        with self.assertRaisesRegex(ValueError, 'ownership'):
            progress.validate(records, tags.replace('| 0.34.3 |', '| 0.34.4 |', 1))
        for section in ('baseline', 'resolved', 'remaining'):
            if records[section]:
                modified = copy.deepcopy(records)
                modified[section].popitem()
                with self.assertRaisesRegex(ValueError, 'checkpoint'):
                    progress.validate(modified, tags)
        # Exercise both sides of the release transition even after the queue drains.
        with patch.object(progress, 'RULES', {'one'}), patch.object(progress, 'CHECKPOINT', set()):
            example = dict(records, remaining={'one': 'wire rule'}, resolved={})
            progress.validate(example, tags)
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                progress.validate(example, tags, strict=True)
            closed = dict(example, remaining={}, resolved={'one': dict(
                authority='Example clause', disposition='implemented', test='tests::example')})
            with self.assertRaisesRegex(ValueError, 'checkpoint'):
                progress.validate(closed, tags)
            with patch.object(progress, 'CHECKPOINT', {'one'}):
                self.assertIn('asn1::tests::example', progress.validate(closed, tags, strict=True))
                with self.assertRaisesRegex(ValueError, 'checkpoint'):
                    progress.validate(example, tags)
                for field, value in (('authority', ''), ('disposition', 'deferred'),
                                     ('test', records['baseline']['real'])):
                    modified = copy.deepcopy(closed)
                    modified['resolved']['one'][field] = value
                    with self.assertRaises(ValueError):
                        progress.validate(modified, tags)

    def test_der_acceptance_evidence_requires_executed_campaigns(self):
        with patch.object(sys, 'path', [str(scoped.ROOT / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        calls = []
        def verify(target, digest):
            calls.append((target, digest))
            if target == 'absent':
                raise ValueError('missing')
        runner = {'source': lambda: 'fixture', 'TARGETS': ('one', 'two'), 'verify': verify}
        with patch.object(progress.runpy, 'run_path', return_value=runner):
            progress.campaign_evidence(scoped.ROOT)
            self.assertEqual(calls, [('one', 'fixture'), ('two', 'fixture')])
            runner['TARGETS'] = ('absent',)
            with self.assertRaisesRegex(ValueError, 'missing or stale one-hour'):
                progress.campaign_evidence(scoped.ROOT)

    def test_der_frozen_platform_record_keeps_each_execution_and_replay(self):
        for milestone in ('0.34.3', '0.34.4', '0.34.4-schema-update', '0.34.4-open-pair',
                          '0.34.5', '0.34.6', '0.34.6-conformance', '0.34.7', '0.34.8'):
            with self.subTest(milestone=milestone):
                self.check_der_platform_record(milestone)

    def check_der_platform_record(self, milestone):
        root = scoped.ROOT
        with patch.object(sys, 'path', [str(root / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        data = (root / f'assurance/der-foundation/v{milestone}-platforms.tsv').read_bytes()
        def verify(body):
            return progress.platform_report(body, milestone)
        self.assertEqual(verify(data), {'0.34.8': 140, '0.34.7': 70}.get(milestone, 50))
        if milestone == '0.34.7':
            for old, new in ((b'36', b'34'), (b'12', b'11'), (b'5', b'4')):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    verify(data.replace(b'\t' + old + b'\t', b'\t' + new + b'\t', 1))
        if milestone == '0.34.6-conformance':
            for old_count in (b'28', b'30'):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    verify(data.replace(b'\t34\t', b'\t' + old_count + b'\t', 1))
        rows = data.splitlines(keepends=True)
        for i in range(1, len(rows)):
            with self.subTest(row=i), self.assertRaisesRegex(ValueError, 'missing DER'):
                verify(b''.join(rows[:i] + rows[i + 1:]))
        for marker, changed in (
            ('header', data.replace(b'target', b'arch', 1)),
            ('duplicate', data + rows[-1]),
            ('unexpected', data.replace(b'host-cpu-kvm', b'build-only', 1)),
            ('unexpected', data.replace(b'1.100.1', b'1.100.0', 1)),
            ('incomplete', data.replace(b'\t14\t', b'\t13\t', 1)),
        ):
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, marker):
                verify(changed)
        for mode, marker in ((b'qemu-user', 'different native'), (b'host-cpu-kvm', 'frozen')):
            row = next(r for r in rows if mode in r)
            digest = row.rstrip().split(b'\t')[-1]
            changed = data.replace(row, row.replace(digest, b'f' * 64))
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, marker):
                verify(changed)

    def test_der_cex_deferral_is_only_for_the_documented_profile(self):
        root = scoped.ROOT
        with patch.object(sys, 'path', [str(root / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        directory = root / 'assurance/der-foundation'
        records = tomllib.loads((directory / 'v0.34.3.toml').read_text())
        tags = (directory / 'consumer/src/universal-tags.md').read_text()
        names = progress.validate(records, tags, strict=True)
        self.assertIn('asn1::basic::registered::tests::japanese::'
                      'japan_marc_cex_consumes_only_the_six_parameterless_controls', names)
        for field, value in (('reopen_when', 'later'), ('disposition', 'implemented'),
                             ('blocker', 'All of GeneralString'), ('test', 'tests::other')):
            altered = copy.deepcopy(records)
            altered['resolved']['B1b'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'CEX scope'):
                progress.validate(altered, tags, strict=True)
        moved = copy.deepcopy(records)
        moved['resolved']['B1a'] = moved['resolved']['B1b']
        with self.assertRaisesRegex(ValueError, 'DER disposition'):
            progress.validate(moved, tags, strict=True)
        with self.assertRaisesRegex(ValueError, 'full repertoire unavailable: B1b'):
            progress.validate(records, tags, full=True)
        for version in ('0.34.3', '0.34.4', '0.34.5', '0.34.6-rc.1', '0.34.6', '0.35.0'):
            original = Path.read_text
            def read(path):
                if path == root / 'release-crates.toml':
                    return f'[release]\nversion = "{version}"\n'
                return original(path)
            with self.subTest(version=version), patch.object(Path, 'read_text', read):
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    self.assertEqual(progress.load(root), names)
                self.assertIn('B1b profile only', log.getvalue())
                with self.assertRaisesRegex(ValueError, 'full repertoire unavailable: B1b'):
                    progress.load(root, full=True)
        readme = root / 'crates/brynja-encoding-der/README.md'
        for before, after in (('❌', '✅'), ('By agreement only: six', 'By default: six'),
                              ('1C 53', '1C 54'),
                              ('rejects all CEX', 'accepts all CEX')):
            with self.subTest(before=before), patch.object(
                Path, 'read_text', lambda path: original(path).replace(before, after)
                if path == readme else original(path)
            ):
                with self.assertRaisesRegex(ValueError, 'CEX limitation'):
                    progress.load(root)

    def test_der_evidence_deferral_is_visible_and_expires(self):
        def fixture(version='0.34.7', stage='internal', due='0.34.10', active=False,
                    release_version=None):
            self.write('release-crates.toml',
                       f'[release]\nversion="{release_version or version}"\nstage="{stage}"\n')
            marker = f'deferred_der_evidence="{due}"\n' if due else ''
            check = 'der-acceptance-evidence' if active else 'fixture'
            self.write(scoped.PLAN, f'schema=1\nversion="{version}"\nscope="fixture"\n{marker}'
                       f'[[checks]]\nid="{check}"\ncommand=["fixture"]\ntimeout_seconds=1\n')
            with contextlib.redirect_stdout(io.StringIO()) as output:
                scoped.gate(version, listing=True, root=self.root)
            return output.getvalue()

        self.assertIn('DEFERRED (not passed): der-acceptance-evidence', fixture())
        for options in (dict(stage='public'), dict(release_version='0.34.8'),
                        dict(due='0.34.11'), dict(active=True)):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, 'deferral'):
                fixture(**options)
        for version in ('0.34.7', '0.34.8', '0.34.9', '0.34.10'):
            with self.subTest(version=version):
                if version != '0.34.7':
                    with self.assertRaisesRegex(ValueError, 'deferral'):
                        fixture(version)
                with self.assertRaisesRegex(ValueError, 'missing DER'):
                    fixture(version, due=None)
                self.assertNotIn('DEFERRED', fixture(version, due=None, active=True))

    def test_fixed_limb_internal_milestone_is_scoped_and_does_not_publish(self):
        plan = scoped.load('0.34.8')
        commands = {check['id']: check['command'] for check in plan['checks']}
        self.assertEqual(len(commands), 57)
        self.assertEqual(commands['ber-framing-contract'], ['python3', 'scripts/pki/test-ber-framing.py'])
        self.assertIn('ber-framing-contract', plan['ci_checks'])
        self.assertIn("codec-fuzz-controls", plan["ci_checks"])
        self.assertEqual(commands['der-acceptance-evidence'], ['python3', 'scripts/pki/der_progress.py', '--require-evidence'])
        self.assertNotIn('deferred_der_evidence', plan)
        self.assertNotIn('der-acceptance-evidence', plan['ci_checks'])
        self.assertIn('typed and schema-aware BER decoding', plan['scope'])
        self.assertEqual(commands['der-ownership'], ['python3', 'scripts/pki/check-der-consumer.py', '--require-complete'])
        self.assertIn('der-ownership', plan['ci_checks'])
        self.assertEqual(commands['der-cleanup'], ['python3', 'scripts/pki/check-der-cleanup.py'])
        fixture = ['python3', 'scripts/pki/check-der-ownership.py']
        self.assertEqual(commands['der-ownership-core'], fixture)
        self.assertEqual(commands['der-ownership-adapter'], fixture + ['--features', 'adapter'])
        for check in ('der-cleanup', 'der-ownership-core', 'der-ownership-adapter'):
            self.assertIn(check, plan['ci_checks'])
        self.assertEqual(commands['prime-field-foundation'], ['python3', 'scripts/cryptography/check-prime-field.py'])
        self.assertIn('crypto-lint', plan['ci_checks'])
        lint = commands['crypto-lint']
        packages = [name for flag, name in zip(lint, lint[1:]) if flag == '-p']
        for name in ('brynja-math-prime-field', 'brynja-math-fixed'):
            self.assertIn(name, packages)
        self.assertIn('brynja-math-fixed/secret-exponent', lint[lint.index('--features') + 1].split(','))
        self.assertEqual(commands['fixed-limb-foundation'], ['python3', 'scripts/cryptography/check-fixed-limb.py'])
        self.assertEqual(commands['rfc8439-packaged-chain'], ['python3', 'scripts/cryptography/check-rfc8439-consumer.py'])
        self.assertEqual(commands['poly1305-native-record'],
                         ['python3', 'scripts/cryptography/check-poly1305-native-record.py'])
        self.assertEqual(commands['chacha20poly1305-packaged-endpoints'],
                         ['python3', 'scripts/cryptography/check-poly1305-packages.py', '--aead'])
        self.assertEqual(commands['chacha20poly1305-vectors'],
                         ['python3', 'scripts/cryptography/check-chacha20poly1305-vectors.py'])
        self.assertEqual(commands['poly1305-vectors'], ['python3', 'scripts/cryptography/test-poly1305-vectors.py'])
        self.assertEqual(commands['aes-leaf-identity'], ['python3', 'scripts/aes/check-aes-leaf-identity.py'])
        self.assertEqual(commands['sha256-policy'], ['python3', 'scripts/sha2/check-sha256.py'])
        self.assertEqual(commands['static-cpu-source-policy'],
                         ['python3', 'scripts/cpu/check-static-execution.py', '--policy-only'])
        self.assertEqual(commands['chacha20-installed-controls'],
                         ['python3', 'scripts/cryptography/test-chacha20-installed.py'])
        self.assertEqual(commands['chacha20-parallel-owner'],
                         ['cargo', 'test', '--locked', '--offline', '--release', '--manifest-path',
                          'assurance/chacha20-parallel/Cargo.toml', '--test', 'parallel'])
        self.assertEqual(commands['unsafe-policy'], ['python3', 'scripts/repository/check-unsafe-policy.py'])
        self.assertEqual(commands['unsafe-regressions'], ['python3', 'scripts/repository/test-unsafe-policy.py'])
        self.assertEqual(commands['gmac-public-consumer'], ['python3', 'scripts/gmac/check-consumer.py', 'public'])
        self.assertEqual(commands['aes-gcm-package-controls'], ['python3', 'scripts/aes-gcm/test-packaged-api.py'])
        self.assertEqual(commands['aead-packaged-endpoints'], ['python3', 'scripts/aes-gcm/check-portable-acceptance.py', '--smoke'])
        self.assertEqual(commands['release-plan'], ['scripts/release/test-release-plan.sh'])
        self.assertEqual(commands['crypto-tests'],
            ['cargo', 'test', '--locked', '-p', 'brynja-aead-chacha20poly1305', '-p', 'brynja-mac-poly1305', '-p', 'brynja-cipher-aes', '-p', 'brynja-universal-hash-ghash', '-p', 'brynja-aead-gcm', '-p', 'brynja-crypto', '-p',
             'brynja-legacy-hkdf', '--no-default-features', '--features', 'brynja-crypto/chacha20poly1305-x86,brynja-crypto/chacha20poly1305-neon,brynja-mac-poly1305/poly1305-rvv,brynja-crypto/hazmat-chacha20,brynja-crypto/gmac-execution,brynja-crypto/aes-gcm-execution,brynja-crypto/hazmat-aes-block,brynja-crypto/external-key-provider,brynja-crypto/ghash-runtime-execution'])
        lint = commands['crypto-lint']
        self.assertIn('brynja-cipher-chacha', lint)
        self.assertEqual(lint[lint.index('--features') + 1], 'brynja-encoding-der/secret-output,brynja-math-fixed/secret-exponent,' + commands['crypto-tests'][-1]
                         + ',brynja-cipher-chacha/chacha20-sse2,brynja-cipher-chacha/chacha20-neon')
        self.assertEqual(commands['aes-provider-api'],
                         ['python3', 'scripts/aes/check-aes-provider-api.py'])
        registry = next(check for check in plan['checks'] if check['id'] == 'registry-tests')
        self.assertEqual(registry['command'],
                         ['python3', 'scripts/release/test-verification-registry.py'])
        self.assertEqual(registry['timeout_seconds'], 300)
        self.assertEqual(commands['facade-integration'],
            ['cargo', 'check', '--locked', '-p', 'brynja', '--no-default-features'])
        self.assertEqual(set(plan['ci_checks']), set(commands) -
                         {'der-acceptance-evidence', 'chacha20poly1305-packaged-endpoints', 'aes-leaf-identity', 'sbom', 'dependency-policy', 'advisories', 'gmac-public-consumer', 'aead-packaged-endpoints', 'ghash-package-controls', 'ghash-packaged-endpoints',
                          'ghash-packaged-runtime-x86', 'hkdf-package-runner-tests', 'hkdf-packaged-endpoints',
                          'aes-downstream-endpoints', 'aes-consumer-format',
                          'aes-consumer-lint-direct', 'aes-consumer-lint-facade'})
        self.assertEqual(commands['aes-owner-contract'],
                         ['python3', 'scripts/cryptography/test-aes-owner-contract.py'])
        self.assertEqual(commands['aes-wide-owner-contract'],
                         ['python3', 'scripts/cryptography/test-aes-wide-owner-contract.py'])
        self.assertEqual(commands['aes-wide-api'],
                         ['python3', 'scripts/aes/check-aes-wide-api.py'])
        self.assertEqual(commands['aes-dataflow-regressions'],
                         ['python3', 'scripts/aes/test-aes-dataflow.py'])
        self.assertEqual(commands['aes-downstream-endpoints'],
                         ['python3', 'scripts/aes/check-aes-consumer.py'])
        consumer_manifest = 'assurance/aes-public-api/Cargo.toml'
        expected_consumer_checks = {
            'aes-consumer-format': ['cargo', '+1.100.1', 'fmt', '--manifest-path',
                                    consumer_manifest, '--check'],
        }
        for route in ('direct', 'facade'):
            expected_consumer_checks['aes-consumer-lint-' + route] = [
                'cargo', '+1.100.1', 'clippy', '--locked', '--offline',
                '--manifest-path', consumer_manifest, '--no-default-features',
                '--features', route, '--all-targets', '--no-deps', '--', '-D', 'warnings']
        workflow = (scoped.ROOT / '.github/workflows/ci.yml').read_text()
        self.assertIn('run: ' + ' '.join(commands['aead-packaged-endpoints']), workflow)
        # The dedicated push/PR job runs these once, outside the generic CI subset.
        job = workflow.split('\n  ghash-public-api:\n', 1)[1].split('\n  checks:', 1)[0]
        self.assertIn('run: ' + ' '.join(commands['gmac-public-consumer']), job)
        steps = [line.strip() for line in job.splitlines()]
        for check, file in [('ghash-package-controls', 'test-packaged-api.py'),
                            ('ghash-packaged-endpoints', 'check-packaged-api.py'),
                            ('ghash-packaged-runtime-x86', 'check-packaged-runtime.py')]:
            self.assertEqual(commands[check], ['python3', 'scripts/ghash/' + file])
            run_at = steps.index(' '.join(commands[check]))
            for prerequisite in ('cargo +1.100.1 fetch --locked',
                                 'sudo apt-get install -y --no-install-recommends qemu-user',
                                 *(f'rustup toolchain install {v} --profile minimal --target thumbv7em-none-eabi'
                                   for v in ('1.90.0', '1.100.1'))):
                self.assertLess(steps.index(prerequisite), run_at)
        for name, command in expected_consumer_checks.items():
            self.assertEqual(commands[name], command)
            self.assertIn(' '.join(command), workflow)
        self.assertEqual(commands['hkdf-package-runner-tests'],
                         ['python3', 'scripts/hkdf/test-hkdf-public-api.py'])
        self.assertEqual(commands['hkdf-packaged-endpoints'],
                         ['python3', 'scripts/hkdf/check-hkdf-public-api.py', '--family', 'all'])
        for command in commands.values():
            self.assertNotIn('--workspace', command)
            self.assertNotIn('--all', command)
            self.assertNotIn('publish', command)
            self.assertNotIn('miri', command)
            self.assertNotIn('kani', command)
            self.assertNotIn('--matrix', command)
            self.assertFalse(any('run-verification' in arg or 'brynja-verify' in arg
                                 or 'check-hkdf-timing.py' in arg
                                 or 'check-aes-timing.py' in arg
                                 or 'check-aes-wide-timing.py' in arg
                                 or 'check-aes-kani.py' in arg
                                 or 'check-aes-dataflow.py' in arg for arg in command))
        release = tomllib.loads((scoped.ROOT / 'release-crates.toml').read_text())
        self.assertEqual(release['release']['version'], '0.34.8')
        self.assertEqual(release['release']['baseline'], '0.30.6')
        self.assertEqual(release['crates']['brynja']['previous_version'], '0.34.7')
        self.assertEqual(release['crates']['brynja']['change'], 'metadata')
        self.assertEqual(release['release']['cumulative_milestones'], ['0.31.0', '0.31.1', '0.31.2', '0.31.3', '0.32.0', '0.32.1', '0.32.2', '0.33.0', '0.33.1', '0.33.2', '0.34.0', '0.34.1', '0.34.2', '0.34.3', '0.34.4', '0.34.5', '0.34.6', '0.34.7', '0.34.8'])
        for name in ('brynja-encoding-ber', 'brynja-encoding-der'):
            self.assertLess(publisher.PUBLISH_ORDER.index('brynja-encoding-asn1'), publisher.PUBLISH_ORDER.index(name))
        for name in ('brynja-encoding-asn1', 'brynja-encoding-ber', 'brynja-encoding-der'):
            self.assertIn(name, packages)
            self.assertIn(name, commands['crypto-format'])
            self.assertEqual(release['crates'][name]['previous_version'], 'unpublished')
            self.assertEqual(release['crates'][name]['change'], 'code')
            self.assertFalse(release['crates'][name]['publish'])
        self.assertIn('standalone portable Poly1305', plan['scope'])
        for name in ('brynja-cipher-aes', 'brynja-universal-hash-ghash'):
            self.assertLess(publisher.PUBLISH_ORDER.index(name), publisher.PUBLISH_ORDER.index('brynja-aead-gcm'))
        self.assertLess(publisher.PUBLISH_ORDER.index('brynja-aead-gcm'), publisher.PUBLISH_ORDER.index('brynja-crypto'))
        self.assertLess(publisher.PUBLISH_ORDER.index('brynja-universal-hash-ghash'), publisher.PUBLISH_ORDER.index('brynja-crypto'))
        self.assertLess(publisher.PUBLISH_ORDER.index('brynja-cipher-aes'),
                        publisher.PUBLISH_ORDER.index('brynja-crypto'))
        self.assertIn('RV64 stays scalar', plan['scope'])
        self.assertNotIn('0.27.7', release['release']['cumulative_milestones'])
        self.assertIn('Portable GHASH', plan['scope'])
        self.assertIn('Portable RFC 8439 ChaCha20', plan['scope'])
        self.assertFalse(any('--differential' in cmd for cmd in commands.values()))
        self.assertEqual(release['release']['stage'], 'internal')
        self.assertTrue(release['release']['exceptional'])
        self.assertIn('bounded BER input framing', release['release']['exception_reason'])
        self.assertLess(publisher.PUBLISH_ORDER.index('brynja-encoding-der'),
                        publisher.PUBLISH_ORDER.index('brynja-pki'))
        self.assertEqual(release['crates']['brynja-crypto-cpu']['change'], 'code')
        for backend in ('AVX2', 'NEON', 'RVV', 'no RVV AEAD pair'):
            self.assertIn(backend, plan['scope'])
        self.assertIn('timing remains unresolved', plan['scope'])
        self.assertIn('RISC-V AES remains evidence-only and unadmitted', plan['scope'])
        self.assertIn('Portable AES-GCM', plan['scope'])
        self.assertIn('Portable GMAC', plan['scope'])
        self.assertIn('AES-NI/PCLMUL', plan['scope'])
        self.assertIn('Linux/Windows x86-64', plan['scope'])
        self.assertIn('Linux/macOS ARM64 AES/PMULL', plan['scope'])
        self.assertFalse(any('check-paired-timing.py' in arg or 'check-paired-archives.py' in arg
                             for command in commands.values() for arg in command))
        self.assertFalse(any(row['publish'] for row in release['crates'].values()))
        for name in ('brynja-core', 'brynja-crypto'):
            with self.subTest(name=name):
                entry = release['crates'][name]
                self.assertEqual(entry['change'], 'code' if name == 'brynja-crypto' else 'unchanged')
                self.assertEqual(entry['version'], entry['previous_version'])
        self.assertIn('brynja-legacy-hkdf', release['crates'])
        order = publisher.PUBLISH_ORDER
        self.assertLess(order.index('brynja-legacy-hmac'), order.index('brynja-legacy-hkdf'))

    def test_aes_ci_endpoints_fetch_before_offline_consumers(self):
        workflow = (scoped.ROOT / '.github/workflows/ci.yml').read_text()
        job = workflow.split('\n  aes-public-api:\n', 1)[1].split('\n  hkdf-public-api:', 1)[0]

        def validate(text):
            fetch = '        run: cargo +1.100.1 fetch --locked\n'
            consumer = '        run: python3 scripts/aes/check-aes-consumer.py\n'
            identity = '        run: python3 scripts/aes/check-aes-leaf-identity.py\n'
            self.assertEqual(text.count(fetch), 1)
            self.assertEqual(text.count(consumer), 1)
            self.assertEqual(text.count(identity), 1)
            self.assertLess(text.index(fetch), text.index('cargo +1.100.1 clippy'))
            self.assertLess(text.index(fetch), text.index(consumer))
            self.assertLess(text.index(fetch), text.index(identity))
            self.assertIn('rustup toolchain install 1.90.0 --profile minimal --target thumbv7em-none-eabi', text)
            self.assertIn('rustup toolchain install 1.100.1 --profile minimal --component rustfmt,clippy --target thumbv7em-none-eabi', text)
            self.assertIn('run: python3 scripts/aes/test-aes-consumer.py', text)
            for route in ('direct', 'facade'):
                self.assertIn(f'--no-default-features --features {route} --all-targets --no-deps -- -D warnings', text)
            for token in ('--matrix', 'check-aes-timing.py', 'check-aes-kani.py',
                          'check-aes-dataflow.py', 'brynja-verify', 'continue-on-error'):
                self.assertNotIn(token, text)

        validate(job)
        for before, after in [('fetch --locked', 'fetch --locked --offline'),
                              ('check-aes-leaf-identity.py', 'unrelated.py'),
                              ('check-aes-consumer.py\n', 'check-aes-consumer.py --matrix\n'),
                              ('--features facade', '--features direct'),
                              ('--target thumbv7em-none-eabi', '')]:
            with self.subTest(before=before), self.assertRaises(AssertionError):
                validate(job.replace(before, after))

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
        plan = scoped.load('0.34.8')
        for name in ('der-ownership-core', 'der-ownership-adapter', 'prime-field-foundation', 'fixed-limb-foundation', 'chacha20poly1305-vectors', 'poly1305-vectors'):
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
