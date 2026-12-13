#!/usr/bin/env python3
"""Accelerated timing tooling regressions; no real measurements in this suite."""
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from aes_timing_fixture_cases import TimingFixtureCases, r


class AesAcceleratedTimingTests(TimingFixtureCases, unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(r.platform, 'system', return_value='Linux'))
        self.enterContext(patch.object(r.platform, 'machine', return_value='x86_64'))

    def test_cross_preparation_cannot_measure_or_omit_dit(self):
        with patch.object(r.packaged, 'package_sources') as package:
            for options in ({}, {'with_controls': True, 'value_controls': True},
                            {'with_controls': True, 'value_controls': True, 'require_dit': True,
                             'observation': 'not-native'}):
                with self.assertRaises(ValueError):
                    r.check('1.99.1', 'direct', qemu_aarch64=True, **options)
            package.assert_not_called()

    def test_emulated_preflight_never_enters_measurement(self):
        with patch.object(r, 'execute') as execute, self.assertRaisesRegex(ValueError, 'emulation cannot collect'):
            r.validate_controls_and_observe(Path('/binary'), Path('/work'), {}, Path('/logs'),
                'ArmAes', Path('/openssl'), 'hash', 'hash', 'observation',
                execution_prefix=('qemu-aarch64', '-cpu', 'max'))
        execute.assert_not_called()

    def test_cross_probe_is_baseline_and_runs_under_explicit_emulator(self):
        with patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_DIT_HOST_BUNDLE_PASS\n', '')) as execute:
            r.probe_host('1.90.0', 'aarch64-unknown-linux-musl', Path('/probe'), Path('/work'), {}, Path('/logs'),
                         True, ('qemu-aarch64', '-cpu', 'max'))
            build, run = [call.args[0] for call in execute.call_args_list]
            self.assertIn('linker=rust-lld', build)
            self.assertNotIn('target-feature', ' '.join(build))
            self.assertEqual(run, ['qemu-aarch64', '-cpu', 'max', '/probe'])

    def test_required_dit_rejects_wrong_experiment_and_host_before_packaging(self):
        with patch.object(r.packaged, 'package_sources') as package:
            for options in ({}, {'with_controls': True},
                            {'with_controls': True, 'value_controls': True}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    r.check('1.99.1', 'direct', require_dit=True, **options)
            package.assert_not_called()

    def test_dit_flags_are_explicit_and_target_limited(self):
        flags = '-Ctarget-feature=+aes,+neon'
        for target in ('aarch64-unknown-linux-gnu', 'aarch64-unknown-linux-musl', 'aarch64-apple-darwin'):
            self.assertEqual(r.dit_configuration(target, flags, 'ArmAes', True), flags + ',+dit')
            self.assertEqual(r.dit_configuration(target, flags, 'ArmAes', False), flags)
        for target, value, kernel in (('x86_64-unknown-linux-gnu', flags, 'X86AesNi'),
                                      ('aarch64-unknown-linux-musl', flags + ',+dit', 'ArmAes'),
                                      ('aarch64-unknown-none', flags, 'ArmAes')):
            with self.assertRaises(ValueError):
                r.dit_configuration(target, value, kernel, True)

    def test_required_dit_fixture_has_no_silent_default_and_detects_drift(self):
        source = (r.ROOT / 'assurance/aes-accelerated-campaigns/lib.rs').read_text()
        changed = r.dit_authority_fixture(source)
        self.assertIn('Authority::new_with_dit(kernel, public::execution::DitPolicy::Require)', changed)
        self.assertIn('if !result.get()?.dit_enabled()', changed)
        self.assertNotIn('Authority::new(kernel)', changed)
        self.assertEqual(changed.count('AES_FORCED_AUTHORITY:'), 1)
        for bad in (changed, source.replace('    result.get()?;', ''), source + source):
            with self.assertRaises(ValueError):
                r.dit_authority_fixture(bad)

    def test_baseline_dit_probe_rejects_missing_repeated_and_non_dit_markers(self):
        marker = 'AES_DIT_HOST_BUNDLE_PASS\n'
        for stdout, stderr, good in ((marker, '', True), ('', '', False),
                                     ('AES_STATIC_HOST_BUNDLE_PASS\n', '', False),
                                     (marker * 2, '', False), (marker, 'warning', False)):
            result = subprocess.CompletedProcess([], 0, stdout, stderr)
            with self.subTest(stdout=stdout, stderr=stderr), patch.object(r, 'execute', return_value=result) as execute:
                args = ('1.90.0', 'aarch64-unknown-linux-musl', Path('/probe'), Path('/work'), {}, Path('/logs'), True)
                if good:
                    self.assertEqual(r.probe_host(*args).name, 'dit-probe.rs')
                else:
                    with self.assertRaises(ValueError): r.probe_host(*args)
                self.assertEqual(execute.call_count, 2)
                self.assertNotIn('-Ctarget-feature', ' '.join(execute.call_args_list[0].args[0]))

    def test_probe_rejects_specialized_environment_before_execution(self):
        for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'):
            with patch.object(r, 'execute') as execute, self.assertRaises(ValueError):
                r.probe_host('1.90.0', 'aarch64-unknown-linux-musl', Path('/probe'), Path('/work'),
                             {key: '-Ctarget-feature=+dit'}, Path('/logs'), True)
            execute.assert_not_called()

    def test_new_observations_require_shared_address_value_policy_before_packaging(self):
        with patch.object(r.packaged, 'package_sources') as package:
            for options in ({}, {'with_controls': True}, {'value_controls': True},
                            {'with_controls': True, 'value_controls': True, 'isolate_dispatch': True},
                            {'with_controls': True, 'value_controls': True, 'long_batch': True},
                            {'with_controls': True, 'value_controls': True, 'slot_crossover': True}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    r.check('1.99.1', 'direct', 'new-observation', **options)
            package.assert_not_called()

    def test_address_diagnostic_keeps_flags_without_claiming_a_pass(self):
        for control in ('separate-values', 'separate-identical'):
            with tempfile.TemporaryDirectory() as temporary, \
                 patch.object(r.platform, 'system', return_value='Darwin'), \
                 patch.object(r.platform, 'machine', return_value='arm64'), \
                 patch.object(r.performance, 'apple_host_info', return_value={}), \
                 patch.object(r.timing, 'parse', return_value=[{'alarm': True, 'inconclusive': True}]), \
                 patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0,
                     'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + control + '\nraw', '')) as execute:
                path, output = Path(temporary), io.StringIO()
                with redirect_stdout(output):
                    r.collect(Path('/binary'), path, {}, path, 'ArmAes', control, diagnostic_only=True)
                record = json.loads((path / 'summary.json').read_text())
                self.assertEqual((record['alarms'], record['inconclusive']), (1, 1))
                self.assertIn('diagnostic', record['comparison_role'])
                self.assertIn('not a timing pass', output.getvalue())
                self.assertNotIn('OBSERVED:', output.getvalue())
                execute.assert_called_once()

    def test_diagnostic_role_cannot_hide_shared_results_or_malformed_data(self):
        for control in (None, 'shared-values', 'shared-identical', 'unknown'):
            with patch.object(r, 'execute') as execute, self.assertRaises(ValueError):
                r.collect(Path('/binary'), Path('/unused'), {}, Path('/unused'), 'ArmAes', control, diagnostic_only=True)
            execute.assert_not_called()
        for stderr, parse_failure in (('error', None), ('', ValueError('malformed raw population'))):
            with tempfile.TemporaryDirectory() as temporary, \
                 patch.object(r.platform, 'system', return_value='Darwin'), \
                 patch.object(r.platform, 'machine', return_value='arm64'), \
                 patch.object(r.performance, 'apple_host_info', return_value={}), \
                 patch.object(r.timing, 'parse', side_effect=parse_failure), \
                 patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0,
                     'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: separate-values\nraw', stderr)), \
                 self.assertRaises(ValueError):
                path = Path(temporary)
                r.collect(Path('/binary'), path, {}, path, 'ArmAes', 'separate-values', diagnostic_only=True)

    def test_value_policy_routes_every_control_and_keeps_any_collection_failure(self):
        for failed_control in (None, *r.controls.CONTROLS):
            with tempfile.TemporaryDirectory() as temporary, patch.object(r.oracle, 'digest', return_value='hash'), \
                 patch.object(r.controls, 'preflight'), \
                 patch.object(r, 'execute', side_effect=lambda command, *args: subprocess.CompletedProcess(command, 0,
                     'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + command[-1] + '\nbody', '')), \
                 redirect_stdout(io.StringIO()):
                calls = []
                def collect(*args, **kwargs):
                    control = args[-1]
                    calls.append(control)
                    self.assertEqual(kwargs, {'diagnostic_only': True} if control.startswith('separate-') else {})
                    if control == failed_control:
                        raise ValueError('invalid collection or shared alarm/noise')
                path = Path(temporary)
                with patch.object(r, 'collect', side_effect=collect):
                    args = (Path('/binary'), path, {}, path, 'ArmAes', Path('/oracle'), 'hash', 'hash', 'declared')
                    if failed_control:
                        with self.assertRaises(ValueError): r.validate_controls_and_observe(*args, value_controls=True)
                    else:
                        r.validate_controls_and_observe(*args, value_controls=True)
                self.assertEqual(calls, list(r.controls.CONTROLS))
                record = json.loads((path / 'experiment.json').read_text())
                self.assertEqual(record['value_comparison'], 'shared-values')
                self.assertEqual(record['negative_control'], 'shared-identical')
                self.assertEqual(len(record['failures']), int(failed_control is not None))

    def test_apple_timing_keeps_alarms_and_noise_without_affinity_or_retry(self):
        for alarm, noise in ((False, False), (True, False), (False, True)):
            with tempfile.TemporaryDirectory() as temporary, \
                 patch.object(r.platform, 'system', return_value='Darwin'), patch.object(r.platform, 'machine', return_value='arm64'), \
                 patch.object(r.performance, 'apple_host_info', return_value={'logical_cpu':None, 'affinity':'not pinned'}), \
                 patch.object(r.os, 'sched_setaffinity', create=True) as affinity, \
                 patch.object(r.timing, 'parse', return_value=[{'alarm':alarm, 'inconclusive':noise}]), \
                 patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_FORCED_AUTHORITY: ArmAes\nraw', '')) as execute:
                path = Path(temporary)
                with redirect_stdout(io.StringIO()):
                    if alarm or noise:
                        with self.assertRaises(ValueError):r.collect(Path('/binary'), path, {}, path, 'ArmAes')
                    else:r.collect(Path('/binary'), path, {}, path, 'ArmAes')
                execute.assert_called_once();affinity.assert_not_called()
                summary = json.loads((path / 'summary.json').read_text())
                self.assertEqual((summary['alarms'], summary['inconclusive']), (int(alarm), int(noise)))
                self.assertIsNone(json.loads((path / 'host.json').read_text())['logical_cpu'])

    def test_apple_overhead_and_context_failure_never_retry(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(r.platform, 'system', return_value='Darwin'), patch.object(r.platform, 'machine', return_value='arm64'), \
             patch.object(r.performance, 'apple_host_info', return_value={'logical_cpu':None}) as host, \
             patch.object(r.dispatch, 'parse_overhead', return_value={'diagnostic_only':True}), \
             patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'raw', '')) as execute:
            path = Path(temporary)
            r.collect_overhead(Path('/binary'), path, {}, path)
            execute.assert_called_once()
            self.assertIsNone(json.loads((path / 'overhead-host.json').read_text())['logical_cpu'])
            execute.reset_mock();host.side_effect = subprocess.TimeoutExpired('sysctl', 10)
            with self.assertRaises(subprocess.TimeoutExpired):r.collect_overhead(Path('/binary'), path, {}, path)
            with self.assertRaises(subprocess.TimeoutExpired):r.collect(Path('/binary'), path, {}, path, 'ArmAes')
            execute.assert_not_called()

    def test_fixture_adaptation_is_reversible_and_policy_unchanged(self):
        original = r.timing.FIXTURE.read_text()
        adapted = r.fixture(original)
        self.assertNotIn('brynja_aes_public_api_fixture', adapted)
        self.assertIn('$key::new(authority, ', adapted)
        self.assertEqual(adapted.count('$cached::new(authority, '), 2)
        for old, new, count in reversed(r.substitutions()):
            self.assertEqual(adapted.count(new), count)
            adapted = adapted.replace(new, old)
        self.assertEqual(adapted, original)
        self.assertEqual((r.timing.SAMPLES, r.timing.REPEAT, r.timing.WARMUP, r.timing.LIMIT, r.timing.MAX_CV),
                         (8192, 4, 256, 4.5, 1.0))
        self.assertEqual(len(r.timing.CAMPAIGNS), 39)

    def test_fixture_drift_fails_closed(self):
        original = r.timing.FIXTURE.read_text()
        for old, _, _ in r.substitutions():
            with self.subTest(anchor=old), self.assertRaises(ValueError):
                r.fixture(original.replace(old, 'unexpected-plumbing', 1))

    def test_authority_is_exact_and_parser_receives_unmodified_payload(self):
        for kernel in ('X86AesNi', 'ArmAes'):
            marker = r.performance.authority_marker(kernel)
            self.assertEqual(r.payload(marker + '\na\nb\n', kernel), 'a\nb\n')
            for bad in ('', marker, 'extra\n' + marker + '\n', marker.replace(kernel, 'Portable') + '\n'):
                with self.assertRaises(ValueError): r.payload(bad, kernel)
            with self.assertRaises(ValueError):
                r.timing.parse(r.payload(marker + '\n' + marker + '\n', kernel))

    def test_configuration_rejected_before_packaging(self):
        with patch.object(r.packaged, 'package_sources') as package:
            for compiler, route, name in [('stable', 'direct', None), ('1.90.0', 'unknown', None),
                                          ('1.90.0', 'direct', '../escape'), ('1.90.0', 'direct', '')]:
                with self.assertRaises(ValueError): r.check(compiler, route, name)
            for name in r.performance.REJECT:
                with patch.dict(r.os.environ, {name: 'injected'}), self.assertRaises(ValueError):
                    r.check('1.90.0', 'direct')
            package.assert_not_called()

    def test_existing_observation_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(r, 'ROOT', Path(temporary)), \
             patch.dict(r.os.environ, {}, clear=True), patch.object(r.oracle, 'select', return_value=Path('/oracle')), \
             patch.object(r.oracle, 'digest', return_value='digest'), \
             patch.object(r.performance, 'native_configuration', return_value=('target', 'flags', 'ArmAes')), \
             patch.object(r.packaged, 'package_sources') as package:
            path = Path(temporary) / 'target/aes-accelerated-fixed-random/retained'
            path.mkdir(parents=True)
            (path / 'measure.json').write_text('original')
            with self.assertRaises(FileExistsError): r.check('1.90.0', 'direct', 'retained', with_controls=True, value_controls=True)
            self.assertEqual((path / 'measure.json').read_text(), 'original')
            package.assert_not_called()

    def test_collection_retains_alarm_and_noise_before_failing_without_retry(self):
        for alarm, noise in ((False, False), (True, False), (False, True), (True, True)):
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                rows = [{'alarm': alarm, 'inconclusive': noise}]
                stream = io.StringIO()
                with patch.object(r.os, 'sched_getaffinity', create=True, return_value={1, 3}), \
                     patch.object(r.os, 'sched_setaffinity', create=True) as affinity, \
                     patch.object(r.timing, 'host_info', return_value={'logical_cpu': 1}), \
                     patch.object(r.timing, 'parse', return_value=rows), \
                     patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_FORCED_AUTHORITY: ArmAes\nraw', '')) as execute, \
                     redirect_stdout(stream):
                    if alarm or noise:
                        with self.assertRaises(ValueError): r.collect(Path('/binary'), directory, {}, directory, 'ArmAes')
                        self.assertNotIn('OBSERVED:', stream.getvalue())
                    else:
                        r.collect(Path('/binary'), directory, {}, directory, 'ArmAes')
                        self.assertIn('OBSERVED:', stream.getvalue())
                    execute.assert_called_once()
                    self.assertEqual(affinity.call_args_list[0].args, (0, {1}))
                    self.assertEqual(affinity.call_args_list[-1].args, (0, {1, 3}))
                summary = json.loads((directory / 'summary.json').read_text())
                self.assertEqual(summary, {'campaigns': rows, 'alarms': int(alarm), 'inconclusive': int(noise)})

    def test_collection_restores_affinity_on_process_and_parse_failures(self):
        for error in (ValueError('bad output'), subprocess.TimeoutExpired('binary', 600)):
            with tempfile.TemporaryDirectory() as temporary, \
                 patch.object(r.os, 'sched_getaffinity', create=True, return_value={2, 4}), \
                 patch.object(r.os, 'sched_setaffinity', create=True) as affinity, \
                 patch.object(r.timing, 'host_info', return_value={}), \
                 patch.object(r, 'execute', side_effect=error) as execute:
                with self.assertRaises(type(error)):
                    r.collect(Path('/binary'), Path(temporary), {}, Path(temporary), 'ArmAes')
                execute.assert_called_once()
                self.assertEqual(affinity.call_args_list[-1].args, (0, {2, 4}))

    def test_raw_failures_and_timeouts_are_saved_by_shared_executor(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch.object(r.packaged.archives.cargo_environment, 'check'), \
                 patch.object(r.performance.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2, 'partial samples', 'failure')):
                with self.assertRaises(ValueError): r.execute(['binary'], directory, {}, directory, 'failure')
            self.assertEqual(json.loads((directory / 'failure.json').read_text())['stdout'], 'partial samples')
            with patch.object(r.packaged.archives.cargo_environment, 'check'), \
                 patch.object(r.performance.subprocess, 'run', side_effect=subprocess.TimeoutExpired('binary', 600, output=b'partial')):
                with self.assertRaises(subprocess.TimeoutExpired): r.execute(['binary'], directory, {}, directory, 'timeout')
            self.assertEqual(json.loads((directory / 'timeout.json').read_text())['stdout'], 'partial')

    def test_registry_is_correctness_only_and_covers_both_routes_and_compilers(self):
        registry = tomllib.loads((r.ROOT / 'verification/checks.toml').read_text())
        checks = [c for c in registry['checks'] if c.get('category') == 'aes-accelerated-timing-fixture']
        self.assertEqual(len(checks), 4)
        configurations = set()
        for check in checks:
            compiler, route = check['command'][3], check['command'][5]
            configurations.add((compiler, route))
            self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-accelerated-fixed-random.py', '--toolchain', compiler, '--route', route])
            self.assertEqual(check['success']['exact_tests'], 4)
            self.assertEqual(check['success']['unique_lines'], [f'AES_ACCELERATED_TIMING_FIXTURE_PASS: {compiler} {route}; 4 tests; 234 vectors; correctness only'])
            self.assertTrue(set(r.performance.REJECT) <= set(check['reject_environment']))
            self.assertIn('aes-accelerated-timing', check['inputs'])
            self.assertIn('aes-fixed-random', check['inputs'])
        self.assertEqual(configurations, {(c, route) for c in ('1.90.0', '1.99.1') for route in ('direct', 'facade')})

    def test_default_does_not_measure_and_failed_preflight_never_measures(self):
        for observation in (None, 'named'):
            for valid in (True, False):
                with patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_FORCED_AUTHORITY: ArmAes\nbody', '')), \
                     patch.object(r.timing, 'preflight', side_effect=None if valid else ValueError('wrong vector')) as preflight, \
                     patch.object(r.oracle, 'digest', return_value='digest'), patch.object(r, 'collect') as collect:
                    args = (Path('/binary'), Path('/directory'), {}, Path('/artifacts'), 'ArmAes', Path('/oracle'), 'digest', 'digest', observation)
                    if valid:
                        r.validate_and_observe(*args)
                    else:
                        with self.assertRaises(ValueError): r.validate_and_observe(*args)
                    self.assertEqual(collect.call_count, int(valid and observation is not None))
                    preflight.assert_called_once_with('body', Path('/oracle'), {})

    def test_binary_and_oracle_identity_are_checked_even_after_alarm(self):
        for failure in (None, ValueError('alarm'), subprocess.TimeoutExpired('binary', 600)):
            with patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_FORCED_AUTHORITY: ArmAes\nbody', '')), \
                 patch.object(r.timing, 'preflight'), patch.object(r.oracle, 'digest', return_value='digest') as digest, \
                 patch.object(r, 'collect', side_effect=failure):
                args = (Path('/binary'), Path('/directory'), {}, Path('/artifacts'), 'ArmAes', Path('/oracle'), 'digest', 'digest', 'named')
                if failure:
                    with self.assertRaises(type(failure)): r.validate_and_observe(*args)
                else:
                    r.validate_and_observe(*args)
                self.assertEqual([call.args[0] for call in digest.call_args_list],
                                 [Path('/binary'), Path('/oracle'), Path('/binary'), Path('/oracle')])
        with patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'AES_FORCED_AUTHORITY: ArmAes\nbody', '')), \
             patch.object(r.timing, 'preflight'), patch.object(r.oracle, 'digest', return_value='changed'), \
             patch.object(r, 'collect') as collect:
            with self.assertRaises(ValueError): r.validate_and_observe(*args)
            collect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
