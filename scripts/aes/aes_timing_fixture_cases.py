"""Simulated batches and adapter controls for the accelerated timing runner."""

import importlib.util
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import tomllib
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('accelerated_timing', Path(__file__).with_name('check-aes-accelerated-fixed-random.py'))
r = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)


class TimingFixtureCases:
    def test_batch_fixture_changes_only_one_repetition_constant(self):
        source = r.controls.fixture(r.fixture(r.timing.FIXTURE.read_text()),
                                    (r.ROOT / 'assurance/aes-accelerated-campaigns/timing-controls.rs').read_text())
        source = r.dispatch.fixture(source, *( (r.ROOT / f'assurance/aes-accelerated-campaigns/timing-{name}.rs').read_text()
                                             for name in ('dispatch', 'overhead')))
        batched = r.batch.fixture(source)
        self.assertEqual(batched.replace('const REPEAT: usize = 1024;', 'const REPEAT: usize = 4;'), source)
        for bad in ('', source.replace('usize = 4;', 'usize = 5;', 1), source + '\nconst REPEAT: usize = 4;',
                    r.fixture(r.timing.FIXTURE.read_text())):
            with self.assertRaises(ValueError): r.batch.fixture(bad)

    def test_batch_policy_preserves_original_and_raw_durations(self):
        original = (r.timing.REPEAT, r.timing.HEADER, r.timing.parse)
        policy = r.batch.policy(r.timing)
        self.assertEqual(policy.REPEAT, 1024)
        self.assertEqual((policy.SAMPLES, policy.WARMUP, policy.SEED, policy.LIMIT, policy.MAX_CV),
                         (8192, 256, r.timing.SEED, 4.5, 1.0))
        with patch.object(r.timing, 'parse', return_value=['unchanged']) as parse:
            self.assertEqual(policy.parse(policy.HEADER + '\nraw durations\n'), ['unchanged'])
            parse.assert_called_once_with(r.timing.HEADER + '\nraw durations\n')
            parse.reset_mock()
            for bad in (r.timing.HEADER + '\nraw', policy.HEADER, policy.HEADER.replace('1024', '512') + '\nraw'):
                with self.assertRaises(ValueError): policy.parse(bad)
            parse.assert_not_called()
        self.assertEqual((r.timing.REPEAT, r.timing.HEADER, r.timing.parse), original)

    def test_batch_requires_controls_and_isolation_before_packaging(self):
        with patch.object(r.packaged, 'package_sources') as package:
            for controls, isolation in ((False, False), (True, False), (False, True)):
                with self.assertRaises(ValueError): r.check('1.90.0', 'direct', with_controls=controls, isolate_dispatch=isolation, long_batch=True)
            package.assert_not_called()

    def test_batch_policy_reaches_preflight_overhead_and_each_control(self):
        policy = r.batch.policy(r.timing)
        for observation in (None, 'declared'):
            with tempfile.TemporaryDirectory() as temporary, patch.object(r.oracle, 'digest', return_value='hash'), \
                 patch.object(r.controls, 'preflight') as preflight, \
                 patch.object(r, 'execute', side_effect=lambda command, *args: subprocess.CompletedProcess(command, 0, 'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + command[-1] + '\nbody', '')), \
                 patch.object(r, 'collect_overhead') as overhead, patch.object(r, 'collect') as collect:
                directory = Path(temporary)
                r.validate_controls_and_observe(Path('/binary'), directory, {}, directory, 'ArmAes', Path('/oracle'), 'hash', 'hash', observation, True, policy)
                self.assertEqual(preflight.call_count, 4)
                self.assertTrue(all(c.args[-1] is policy for c in preflight.call_args_list))
                self.assertEqual(overhead.call_count, int(observation is not None))
                self.assertEqual(collect.call_count, 4 if observation else 0)
                self.assertTrue(all(c.kwargs == {'policy': policy} for c in overhead.call_args_list + collect.call_args_list))

    def test_batch_registry_is_correctness_only(self):
        checks = [c for c in tomllib.loads((r.ROOT / 'verification/checks.toml').read_text())['checks']
                  if c.get('category') == 'aes-timing-batch-fixture']
        self.assertEqual(len(checks), 4)
        configurations = set()
        for check in checks:
            compiler, route = check['command'][3], check['command'][5]
            configurations.add((compiler, route))
            self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-accelerated-fixed-random.py', '--toolchain', compiler, '--route', route, '--controls', '--isolate-dispatch', '--long-batch'])
            self.assertEqual(check['success']['exact_tests'], 10)
            self.assertEqual(check['success']['unique_lines'], [f'AES_ACCELERATED_TIMING_BATCH_FIXTURE_PASS: {compiler} {route}; 10 tests; 936 vectors; correctness only'])
        self.assertEqual(configurations, {(c, route) for c in ('1.90.0', '1.99.1') for route in ('direct', 'facade')})

    def test_isolated_fixture_changes_only_timer_macro_and_main(self):
        source = r.controls.fixture(r.fixture(r.timing.FIXTURE.read_text()),
                                    (r.ROOT / 'assurance/aes-accelerated-campaigns/timing-controls.rs').read_text())
        dispatch = (r.ROOT / 'assurance/aes-accelerated-campaigns/timing-dispatch.rs').read_text()
        overhead = (r.ROOT / 'assurance/aes-accelerated-campaigns/timing-overhead.rs').read_text()
        result = r.dispatch.fixture(source, dispatch, overhead)
        self.assertIn(dispatch, result)
        self.assertTrue(result.endswith(overhead))
        self.assertEqual(result[result.index('width!(aes128,'):result.index('fn main()')],
                         source[source.index('width!(aes128,'):source.index('fn main()')])
        self.assertEqual(result[:result.index('// Test fixture only.')], source[:source.index('// Construction,')])
        for old in ('// Construction,', '\nwidth!(aes128,', 'mode.starts_with("public-")',
                    '    run(&args[0], controls::Control::parse(&args[1])?)'):
            with self.assertRaises(ValueError): r.dispatch.fixture(source.replace(old, 'drift', 1), dispatch, overhead)

    def test_isolated_requires_controls_before_any_packaging(self):
        with patch.object(r.packaged, 'package_sources') as package:
            with self.assertRaises(ValueError): r.check('1.90.0', 'direct', isolate_dispatch=True)
            package.assert_not_called()

    def test_isolated_registry_is_correctness_only(self):
        checks = [c for c in tomllib.loads((r.ROOT / 'verification/checks.toml').read_text())['checks']
                  if c.get('category') == 'aes-timing-dispatch-fixture']
        self.assertEqual(len(checks), 4)
        configurations = set()
        for check in checks:
            command = check['command']
            compiler, route = command[3], command[5]
            configurations.add((compiler, route))
            self.assertEqual(command, ['python3', 'scripts/aes/check-aes-accelerated-fixed-random.py', '--toolchain', compiler, '--route', route, '--controls', '--isolate-dispatch'])
            self.assertEqual(check['success']['exact_tests'], 10)
            self.assertEqual(check['success']['unique_lines'], [f'AES_ACCELERATED_TIMING_DISPATCH_FIXTURE_PASS: {compiler} {route}; 10 tests; 936 vectors; correctness only'])
        self.assertEqual(configurations, {(c, route) for c in ('1.90.0', '1.99.1') for route in ('direct', 'facade')})

    def test_isolated_test_population_is_exact(self):
        names = r.controls.TESTS | r.timing.TESTS | r.dispatch.TESTS
        text = '\n'.join([*(f'test {name} ... ok' for name in sorted(names)),
                          'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'])
        r.controls.check_tests(text, r.timing, r.dispatch.TESTS)
        for bad in (text.replace('10 passed', '8 passed'), text.replace('... ok', '... FAILED', 1), text + '\n' + text.splitlines()[0]):
            with self.assertRaises(ValueError): r.controls.check_tests(bad, r.timing, r.dispatch.TESTS)

    def test_overhead_parser_replays_order_and_rejects_malformed_samples(self):
        lines = [f'AES_TIMING_OVERHEAD {r.timing.SAMPLES} {r.timing.REPEAT} {r.timing.WARMUP} {r.timing.SEED}']
        for campaign, name in enumerate(('timer', 'copy')):
            for sample, case in enumerate(list(r.timing.corpus(campaign))[r.timing.WARMUP:]):
                lines.append(f'OVERHEAD {name} {sample} {case[2]} {100 + sample % 3} {100 + sample % 3}')
        lines.append('AES_TIMING_OVERHEAD_END')
        text = '\n'.join(lines)
        summary = r.dispatch.parse_overhead(text, r.timing)
        self.assertTrue(summary['diagnostic_only'])
        self.assertEqual([row['control'] for row in summary['controls']], ['timer', 'copy'])
        self.assertTrue(all(not row['alarm'] for row in summary['controls']))
        first = lines[1].split()
        for replacement in ('', lines[1] + '\n' + lines[1], ' '.join([*first[:3], str(1-int(first[3])), *first[4:]]),
                            lines[1].replace('timer', 'copy'), ' '.join(first[:4] + ['0', '100']),
                            ' '.join(first[:4] + ['NaN', '100']), ' '.join(first[:4] + ['-1', '100'])):
            with self.assertRaises(ValueError): r.dispatch.parse_overhead(text.replace(lines[1], replacement, 1), r.timing)

    def test_overhead_collection_is_once_and_restores_affinity_on_failure(self):
        for failure in (None, ValueError('bad samples')):
            with tempfile.TemporaryDirectory() as temporary, patch.object(r.os, 'sched_getaffinity', create=True, return_value={2, 3}), \
                 patch.object(r.os, 'sched_setaffinity', create=True) as affinity, patch.object(r.timing, 'host_info', return_value={}), \
                 patch.object(r, 'execute', return_value=subprocess.CompletedProcess([], 0, 'raw', '')) as execute, \
                 patch.object(r.dispatch, 'parse_overhead', side_effect=failure, return_value={'diagnostic_only': True}):
                directory = Path(temporary)
                if failure:
                    with self.assertRaises(ValueError): r.collect_overhead(Path('/binary'), directory, {}, directory)
                else:
                    r.collect_overhead(Path('/binary'), directory, {}, directory)
                    self.assertEqual(json.loads((directory / 'overhead-summary.json').read_text()), {'diagnostic_only': True})
                execute.assert_called_once()
                self.assertEqual(execute.call_args.args[0], ['/binary', 'overhead', 'shared-identical'])
                self.assertEqual([c.args for c in affinity.call_args_list], [(0, {2}), (0, {2, 3})])

    def test_isolated_observation_checks_preflight_before_overhead_then_all_arms(self):
        for observation in (None, 'one-shot'):
            events = []
            with tempfile.TemporaryDirectory() as temporary, patch.object(r.oracle, 'digest', return_value='hash'), \
                 patch.object(r.controls, 'preflight', side_effect=lambda *args: events.append('preflight')), \
                 patch.object(r, 'execute', side_effect=lambda command, *args: subprocess.CompletedProcess(command, 0, 'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + command[-1] + '\nbody', '')), \
                 patch.object(r, 'collect_overhead', side_effect=lambda *args: events.append('overhead')), \
                 patch.object(r, 'collect', side_effect=lambda *args: events.append(args[-1])):
                directory = Path(temporary)
                r.validate_controls_and_observe(Path('/binary'), directory, {}, directory, 'ArmAes', Path('/oracle'), 'hash', 'hash', observation, True)
            self.assertEqual(events, ['preflight'] * 4 + (['overhead', *r.controls.CONTROLS] if observation else []))

    def test_control_adapter_is_reversible_and_never_changes_timer(self):
        original = r.fixture(r.timing.FIXTURE.read_text())
        module = (r.ROOT / 'assurance/aes-accelerated-campaigns/timing-controls.rs').read_text()
        adapted = r.controls.fixture(original, module)
        suffix = '\nmod controls {\n' + module + '\n}\n'
        self.assertTrue(adapted.endswith(suffix))
        restored = adapted[:-len(suffix)]
        for old, new, count in reversed(r.controls.substitutions()):
            self.assertEqual(restored.count(new), count)
            restored = restored.replace(new, old)
        self.assertEqual(restored, original)
        self.assertNotIn('Instant', module.split('#[cfg(test)]')[0].replace('// before calling the trial (and thus before Instant::now).', ''))

    def test_control_adapter_drift_rejected(self):
        source = r.fixture(r.timing.FIXTURE.read_text())
        for old, _, _ in r.controls.substitutions():
            with self.assertRaises(ValueError): r.controls.fixture(source.replace(old, 'changed', 1), '')

    def test_control_output_and_test_population_are_exact(self):
        for control in r.controls.CONTROLS:
            text = 'AES_TIMING_CONTROL: ' + control + '\nbody\n'
            self.assertEqual(r.controls.payload(text, control), 'body\n')
            for bad in ('', text.replace(control, 'wrong'), 'extra\n' + text):
                with self.assertRaises(ValueError): r.controls.payload(bad, control)
        good = '\n'.join([*(f'test {name} ... ok' for name in sorted(r.controls.TESTS | r.timing.TESTS)),
                         'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'])
        r.controls.check_tests(good, r.timing)
        for bad in ('', good.replace('8 passed', '7 passed'), good.replace('... ok', '... ignored', 1),
                    good + '\n' + good.splitlines()[0]):
            with self.assertRaises(ValueError): r.controls.check_tests(bad, r.timing)

    def test_control_oracle_checks_all_values_and_classes(self):
        for control in r.controls.CONTROLS:
            expected = [r.timing.HEADER]
            calls = []
            for campaign, (bits, owner, mode) in enumerate(r.timing.CAMPAIGNS):
                cases = list(r.timing.corpus(campaign))
                for sample in (0, r.timing.SAMPLES // 2, r.timing.SAMPLES - 1):
                    for cls in (0, 1):
                        chosen = 0 if control.endswith('-identical') else cls
                        key, block = r.timing.inputs(cases[r.timing.WARMUP + sample], bits, mode, chosen)
                        calls.append((bits, key, block, mode.startswith('decrypt-')))
                        expected.append(f'VECTOR {bits} {owner} {mode} {sample} {cls} ' + bytes([len(calls) % 256] * 16).hex())
            text = '\n'.join(expected + ['AES_FIXED_RANDOM_END preflight'])
            def oracle(command, **kwargs):
                bits, key, block, inverse = calls.pop(0)
                self.assertEqual(command[2], f'-aes-{bits}-ecb')
                self.assertEqual(command[6], key.hex())
                self.assertEqual(command[7], '-d' if inverse else '-e')
                self.assertEqual(kwargs['input'], block)
                return subprocess.CompletedProcess(command, 0, bytes([(234 - len(calls)) % 256] * 16), b'')
            with patch.object(r.controls.subprocess, 'run', side_effect=oracle):
                r.controls.preflight(text, control, Path('/oracle'), {}, r.timing)
            self.assertEqual(calls, [])
            with patch.object(r.controls.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2, b'', b'error')):
                with self.assertRaises(ValueError): r.controls.preflight(text, control, Path('/oracle'), {}, r.timing)

    def test_control_experiment_completes_declared_arms_once_despite_alarms(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(r.oracle, 'digest', return_value='hash'), \
             patch.object(r.controls, 'preflight') as preflight, \
             patch.object(r, 'execute', side_effect=lambda command, *args: subprocess.CompletedProcess(command, 0, 'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + command[-1] + '\nbody', '')), \
             patch.object(r, 'collect', side_effect=[ValueError('alarm'), None, ValueError('noise'), None]) as collect, \
             redirect_stdout(io.StringIO()):
            directory = Path(temporary)
            with self.assertRaises(ValueError):
                r.validate_controls_and_observe(Path('/binary'), directory, {}, directory, 'ArmAes', Path('/oracle'), 'hash', 'hash', 'named')
            self.assertEqual(preflight.call_count, 4)
            self.assertEqual([c.args[-1] for c in collect.call_args_list], list(r.controls.CONTROLS))
            record = json.loads((directory / 'experiment.json').read_text())
            self.assertEqual([row['error'] for row in record['failures']], ['alarm', 'noise'])

    def test_controls_default_and_bad_preflight_do_not_measure(self):
        for valid in (True, False):
            with tempfile.TemporaryDirectory() as temporary, patch.object(r.oracle, 'digest', return_value='hash'), \
                 patch.object(r.controls, 'preflight', side_effect=None if valid else ValueError('bad vector')), \
                 patch.object(r, 'execute', side_effect=lambda command, *args: subprocess.CompletedProcess(command, 0, 'AES_FORCED_AUTHORITY: ArmAes\nAES_TIMING_CONTROL: ' + command[-1] + '\nbody', '')), \
                 patch.object(r, 'collect') as collect:
                args = (Path('/binary'), Path(temporary), {}, Path(temporary), 'ArmAes', Path('/oracle'), 'hash', 'hash', None if valid else 'named')
                if valid:
                    r.validate_controls_and_observe(*args)
                else:
                    with self.assertRaises(ValueError): r.validate_controls_and_observe(*args)
                collect.assert_not_called()

    def test_controls_registry_never_measures(self):
        checks = [c for c in tomllib.loads((r.ROOT / 'verification/checks.toml').read_text())['checks']
                  if c.get('category') == 'aes-timing-controls-fixture']
        self.assertEqual(len(checks), 4)
        for check in checks:
            command = check['command']
            compiler, route = command[3], command[5]
            self.assertEqual(command, ['python3', 'scripts/aes/check-aes-accelerated-fixed-random.py', '--toolchain', compiler, '--route', route, '--controls'])
            self.assertEqual(check['success']['exact_tests'], 8)
            self.assertEqual(check['success']['unique_lines'], [f'AES_ACCELERATED_TIMING_CONTROLS_FIXTURE_PASS: {compiler} {route}; 8 tests; 936 vectors; correctness only'])
