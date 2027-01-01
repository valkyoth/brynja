"""Native, field and encoding evidence checks for scoped releases."""

import copy
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tomllib
from unittest.mock import patch

import scoped_release as scoped


class ReleaseCodecCases:
    def test_poly1305_native_records_require_each_artifact_and_current_inputs(self):
        scripts = scoped.ROOT / 'scripts/cryptography'
        with patch.object(sys, 'path', [str(scripts), *sys.path]):
            gate = runpy.run_path(str(scripts / 'check-poly1305-native-record.py'))
        record = gate['RECORD'].read_text()
        source = gate['source_digest'](scoped.ROOT)
        def validate(record, source):
            gate['validate'](record, source, '0.36.0')
        gate['validate'](record, 'ad20ab7515c6d24a6ee277913b190dba92e78567ba013ca8d12190b784340e4c', '0.35.3')
        gate['validate'](record, 'c97face4db56b04fbac4507e5a7d0575e90ad9c5e99970a21885cfcf730806b9', '0.35.2')
        gate['validate'](record, '25ffb73dc775e4eb5f3b98af9fe53e0969bae5c62ae900221742ec48401532dc', '0.35.1')
        gate['validate'](record, '6554ac99713ac46c7b1552e72bf8e761e37d9c52acf18eb5582de7eec4469b16', '0.35.0')
        gate['validate'](record, '8143321a9d0910408583cdfbdd927c59ef31e0310877a8e9b433a6eb3d110698', '0.34.10')
        gate['validate'](record, '6070c77486d4db8bdd34628eb2eccc68a1509de2b97ef292643ea5a57b3143e6', '0.34.9')
        gate['validate'](record, 'e9f320e017a14ab491320b5446ca5913a97a322d81176126e84fb6289bd6d6b4', '0.34.8')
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
        for digest, release in [(source, '0.35.3'), (old, '0.32.0'), (source, '0.31.3'), (source, '0.32.0'),
                                (prior, '0.32.1'), (source, '0.32.1'),
                                (montgomery, '0.32.2'), (source, '0.32.2'), (exponent, '0.33.0'),
                                (source, '0.33.0'), (source, '0.33.1'), (source, '0.33.2'), (source, '0.34.0'),
                                (source, '0.34.1'), (source, '0.34.2'), (source, '0.34.7'),
                                ('b915522b36b06ece3202dfbdf75c127aa4aa7a021355b0c50d5e27da280acc08', '0.34.8')]:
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
        gate = scoped.ROOT / 'scripts/pki/der_progress.py'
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
        runner = {
            'source': lambda: 'fixture',
            'TARGETS': ('der_frames', 'der_values', 'der_schema'),
            'verify': verify,
        }
        with patch.object(progress.runpy, 'run_path', return_value=runner):
            progress.campaign_evidence(scoped.ROOT)
            self.assertEqual(calls, [
                ('der_frames', 'fixture'),
                ('der_values', 'fixture'),
                ('der_schema', 'fixture'),
            ])
            def missing(target, digest):
                raise ValueError(f'missing {target} for {digest}')
            runner['verify'] = missing
            with self.assertRaisesRegex(ValueError, 'missing or stale one-hour'):
                progress.campaign_evidence(scoped.ROOT)

    def test_der_frozen_platform_record_keeps_each_execution_and_replay(self):
        for milestone in ('0.34.3', '0.34.4', '0.34.4-schema-update', '0.34.4-open-pair',
                          '0.34.5', '0.34.6', '0.34.6-conformance', '0.34.7', '0.34.8', '0.34.9', '0.34.10'):
            with self.subTest(milestone=milestone):
                self.check_der_platform_record(milestone)

    def check_der_platform_record(self, milestone):
        root = scoped.ROOT
        with patch.object(sys, 'path', [str(root / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        data = (root / f'assurance/der-foundation/v{milestone}-platforms.tsv').read_bytes()
        def verify(body):
            return progress.platform_report(body, milestone)
        self.assertEqual(verify(data), {'0.34.10': 230, '0.34.9': 190, '0.34.8': 140, '0.34.7': 70}.get(milestone, 50))
        if milestone == '0.34.10':
            for name in (b'ber_write_secret', b'accept_direct', b'accept_direct_secret',
                         b'accept_facade', b'accept_facade_secret'):
                with self.assertRaisesRegex(ValueError, 'incomplete'):
                    verify(data.replace(b'\t' + name + b'\t', b'\tmissing\t', 1))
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

    def test_der_cex_requires_both_profiles_and_the_original_authority(self):
        root = scoped.ROOT
        with patch.object(sys, 'path', [str(root / 'scripts/pki'), *sys.path]):
            import der_progress as progress
        directory = root / 'assurance/der-foundation'
        records = tomllib.loads((directory / 'v0.34.3.toml').read_text())
        tags = (directory / 'consumer/src/universal-tags.md').read_text()
        names = progress.validate(records, tags, strict=True)
        self.assertIn('asn1::basic::registered::tests::japanese::'
                      'japan_marc_cex_consumes_only_the_six_parameterless_controls', names)
        self.assertEqual(progress.validate(records, tags, full=True), names)
        self.assertIn('asn1::basic::registered::tests::jis::jis_c6225_all_assigned_selectors', names)
        for test in progress.JIS_TESTS:
            self.assertIn('asn1::' + test, names)
        for field, value in (('reopen_when', 'later'), ('disposition', 'profile-only'),
                             ('authority', 'unreviewed source'),
                             ('blocker', 'All of GeneralString'), ('test', 'tests::other')):
            altered = copy.deepcopy(records)
            altered['resolved']['B1b'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'CEX scope'):
                progress.validate(altered, tags, strict=True)
        moved = copy.deepcopy(records)
        moved['resolved']['B1a'] = moved['resolved']['B1b']
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            progress.validate(moved, tags, strict=True)
        observations = ['test asn1::' + name + ' ... ok' for name in progress.JIS_TESTS]
        for rows in (observations[1:], observations + observations[:1]):
            with self.assertRaisesRegex(ValueError, 'JIS CEX regression'):
                progress.check_der_baseline('\n'.join(rows))
        for version in ('0.34.3', '0.34.4', '0.34.5', '0.34.6-rc.1', '0.34.6', '0.35.3', '0.45.0'):
            original = Path.read_text
            def read(path):
                if path == root / 'release-crates.toml':
                    return f'[release]\nversion = "{version}"\n'
                return original(path)
            with self.subTest(version=version), patch.object(Path, 'read_text', read):
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    self.assertEqual(progress.load(root), names)
                    self.assertEqual(progress.load(root, full=True), names)
                self.assertIn('52 assigned commands', log.getvalue())
        readme = root / 'crates/brynja-encoding-der/README.md'
        for before, after in (('✅', '❌'), ('By agreement only: six', 'By default: six'),
                              ('52 assigned commands', '51 assigned commands'),
                              ('1C 53', '1C 54'),
                              ('rejects all CEX', 'accepts all CEX')):
            with self.subTest(before=before), patch.object(
                Path, 'read_text', lambda path: original(path).replace(before, after)
                if path == readme else original(path)
            ):
                with self.assertRaisesRegex(ValueError, 'CEX agreements'):
                    progress.load(root)

    def test_pending_evidence_cannot_execute_or_pass(self):
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')):
            with self.assertRaisesRegex(RuntimeError, 'evidence verifier pending; release blocked'):
                scoped.execute(dict(id='ber-acceptance-evidence', command=['pending-evidence', 'BER'],
                                    timeout_seconds=30))

    def test_codec_evidence_deferral_is_visible_and_expires(self):
        def fixture(version, stage='internal', due='0.35.2', codecs=(),
                    release_version=None, key='deferred_codec_evidence', bounded=False):
            self.write('release-crates.toml',
                       f'[release]\nversion="{release_version or version}"\nstage="{stage}"\n')
            marker = f'{key}="{due}"\n' if due else ''
            checks = ''.join(
                f'[[checks]]\nid="{codec}-acceptance-evidence"\ncommand=["{codec}"]\ntimeout_seconds=1\n'
                for codec in codecs
            )
            if bounded:
                checks += '[[checks]]\nid="ber-bounded-evidence"\ncommand=["bounded"]\ntimeout_seconds=1\n'
            self.write(scoped.PLAN, f'schema=1\nversion="{version}"\nscope="fixture"\n{marker}'
                       '[[checks]]\nid="fixture"\ncommand=["fixture"]\ntimeout_seconds=1\n' + checks)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                scoped.gate(version, listing=True, root=self.root)
            return output.getvalue()

        all_codecs = ('der', 'ber', 'cer')
        for version in ('0.34.7', '0.34.8', '0.34.9', '0.34.10', '0.35.0', '0.35.1'):
            ber_due = version in ('0.34.10', '0.35.0', '0.35.1')
            with self.subTest(version=version):
                notice = fixture(version)
                self.assertIn('DEFERRED (not passed)', notice)
                self.assertIn(f'internal v{version}', notice)
                self.assertIn('joint DER/BER/CER evidence required at v0.35.2', notice)
                self.assertEqual('bounded BER campaign due at v0.35.2' in notice, ber_due)
                self.assertIn('fixture:', notice)
                for options in (dict(stage='public'), dict(release_version='0.35.2'),
                                dict(due='0.34.10'), dict(due='0.35.3'),
                                dict(key='deferred_der_evidence'),
                                *(dict(codecs=(name,)) for name in all_codecs)):
                    with self.assertRaisesRegex(ValueError, 'deferral'):
                        fixture(version, **options)
                with self.assertRaisesRegex(ValueError, 'missing DER'):
                    fixture(version, due=None)
                if ber_due:
                    with self.assertRaisesRegex(ValueError, 'missing BER'):
                        fixture(version, due=None, codecs=('der',))
                self.assertNotIn('DEFERRED', fixture(version, due=None, codecs=all_codecs))
        with self.assertRaisesRegex(ValueError, 'deferral'):
            fixture('0.34.10', release_version='0.35.0')
        for version in ('0.34.6', '0.34.11', '0.34.13', '0.35.2-rc.1', '0.35.2', '0.35.3'):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'deferral'):
                fixture(version)
        for version in ('0.35.2-rc.1', '0.35.2', '0.35.3-rc.1', '0.35.3'):
            for missing in all_codecs:
                others = tuple(name for name in all_codecs if name != missing)
                with self.subTest(version=version, missing=missing):
                    with self.assertRaisesRegex(ValueError, 'missing ' + missing.upper()):
                        fixture(version, due=None, codecs=others)
            with self.assertRaisesRegex(ValueError, 'missing bounded BER'):
                fixture(version, due=None, codecs=all_codecs)
            self.assertNotIn('DEFERRED', fixture(version, due=None, codecs=all_codecs, bounded=True))
