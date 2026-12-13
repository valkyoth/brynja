#!/usr/bin/env python3
"""Fail-closed AES runner regressions; fake compilers/verifiers, no crypto runs."""
import argparse
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aes_codegen_runner_tests import (
    OperationCodegenTests, OwnerCodegenTests, load, operation, owner,
)

api = load('check-aes-api')
kani = load('check-aes-kani')
mutation = load('check-aes-mutations')


class ScratchTests(unittest.TestCase):
    def result(self):
        message = {'level': 'error', 'code': {'code': 'E0080'},
                   'message': 'evaluation panicked: AES scratch must not be empty',
                   'spans': [{'is_primary': True, 'file_name': 'src/aes.rs'}]}
        return SimpleNamespace(returncode=101, stdout=json.dumps({'reason': 'compiler-message', 'message': message}), stderr='')

    def test_exact_scratch_diagnostic(self):
        result = self.result()
        self.assertTrue(mutation.scratch_rejected(result))
        for code, output in [(0, result.stdout), (-9, result.stdout), (101, ''), (101, 'null'),
                             (101, result.stdout.replace('E0080', 'E0432')),
                             (101, result.stdout.replace('src/aes.rs', 'src/other.rs')),
                             (101, result.stdout + '\n' + result.stdout)]:
            self.assertFalse(mutation.scratch_rejected(SimpleNamespace(returncode=code, stdout=output)))

    def test_scratch_source_restored_even_on_wrong_failure(self):
        for accepted in (True, False):
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                (directory / 'src').mkdir()
                source = directory / 'src/aes.rs'
                source.write_text('original')
                with patch.object(mutation.verifier, 'run') as run, \
                     patch.object(mutation.subprocess, 'run', return_value=self.result()), \
                     patch.object(mutation, 'scratch_rejected', return_value=accepted), \
                     patch('builtins.print') as emit:
                    if accepted:
                        mutation.scratch_contract(directory, '1.99.1')
                        self.assertEqual(run.call_count, 2)
                        emit.assert_called_once_with(mutation.SCRATCH_MARKER, flush=True)
                    else:
                        with self.assertRaises(ValueError):
                            mutation.scratch_contract(directory, '1.99.1')
                        emit.assert_not_called()
                self.assertEqual(source.read_text(), 'original')

    def test_scratch_macro_must_originate_in_production_source(self):
        result = self.result()
        row = json.loads(result.stdout)
        span = row['message']['spans'][0]
        span.update(file_name='/rustc/core/panic.rs', expansion={'span': {'file_name': 'src/aes.rs'}})
        result.stdout = json.dumps(row)
        self.assertTrue(mutation.scratch_rejected(result))
        span['expansion']['span']['file_name'] = 'src/other.rs'
        result.stdout = json.dumps(row)
        self.assertFalse(mutation.scratch_rejected(result))


def diagnostic(code='E0277', source='probe.rs', primary=True, status=1):
    message = {'$message_type': 'diagnostic', 'level': 'error', 'code': {'code': code},
               'spans': [{'file_name': str(source), 'is_primary': primary}]}
    return SimpleNamespace(returncode=status, stderr=json.dumps(message))


class ApiTests(unittest.TestCase):
    def test_api_selector_tracks_checkout_not_a_compiler_allowlist(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'Cargo.toml').write_text('[workspace.package]\nrust-version="1.91"')
            pin = root / 'rust-toolchain.toml'
            pin.write_text('[toolchain]\nchannel="1.101.2"')
            parser = argparse.ArgumentParser()
            api.toolchain_argument(parser, root)
            self.assertEqual(parser.parse_args([]).toolchain, '1.101.2')
            for v in ('1.91.0', '1.101.2', '1.90.0', '1.99.1', '1.100.0'):
                self.assertEqual(parser.parse_args([v]).toolchain, v)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(['nightly'])
            for v in ('stable', '1.101', '1.89.9'):
                pin.write_text(f'[toolchain]\nchannel="{v}"')
                with self.assertRaises(ValueError):
                    api.toolchain_argument(argparse.ArgumentParser(), root)

    def test_population_and_nearby_controls(self):
        cases = api.probes()
        self.assertEqual(len(cases), 58)
        self.assertEqual(len({c[0] for c in cases}), 58)
        for name, negative, positive, code in cases:
            self.assertNotEqual(negative, positive, name)
            self.assertRegex(code, '^E[0-9]{4}$')

    def test_exact_code_and_primary_source_required(self):
        self.assertTrue(api.diagnostic_matches(diagnostic(), 'E0277', Path('probe.rs')))
        for result in (diagnostic('E0463'), diagnostic(source='dependency.rs'),
                       diagnostic(primary=False), diagnostic(status=0), diagnostic(status=-9)):
            self.assertFalse(api.diagnostic_matches(result, 'E0277', Path('probe.rs')))

    def test_empty_malformed_duplicate_or_uncoded_error_rejected(self):
        original = diagnostic()
        for text in ('', 'not json', 'null', original.stderr + '\n' + original.stderr,
                     json.dumps({'$message_type': 'diagnostic', 'level': 'error', 'code': None, 'spans': []})):
            self.assertFalse(api.diagnostic_matches(SimpleNamespace(returncode=1, stderr=text), 'E0277', Path('probe.rs')))

    def test_abort_summary_is_not_an_extra_error(self):
        result = diagnostic()
        result.stderr += '\n' + json.dumps({'$message_type': 'diagnostic', 'level': 'error',
                                             'code': None, 'spans': [], 'message': 'aborting due to 1 previous error'})
        self.assertTrue(api.diagnostic_matches(result, 'E0277', Path('probe.rs')))

    def invoke(self, *, positive_fails=False, wrong_negative=False, missing_artifact=False,
               split_layout=False, escaped=False):
        commands = []
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            deps = directory / 'target/debug/deps'
            deps.mkdir(parents=True)
            artifact = deps / 'libbrynja_crypto-test.rlib'
            artifact.touch()
            dep_dir = (directory / 'target/debug/build/core/123/out' if split_layout else deps)
            if escaped:
                dep_dir = directory / 'outside-target'
            dep_dir.mkdir(parents=True, exist_ok=True)
            dependency = dep_dir / 'libbrynja_core-test.rlib'
            dependency.touch()
            cases = {negative: code for _, negative, _, code in api.probes()}

            def run(command, *_args):
                commands.append(command)
                if command[0] == 'cargo':
                    if missing_artifact:
                        return ''
                    return '\n'.join(json.dumps({'reason': 'compiler-artifact', 'target': {'name': name},
                                                 'filenames': [str(path)]}) for name, path in
                                     [('brynja_core', dependency), ('brynja_crypto', artifact)])
                if positive_fails:
                    raise RuntimeError('positive control failed')
                return ''

            def compile_negative(command, **_kwargs):
                commands.append(command)
                source = Path(command[-1])
                return diagnostic('E0463' if wrong_negative else cases[source.read_text()], source)

            with (patch.object(api.verifier, 'run', side_effect=run),
                  patch.object(api.subprocess, 'run', side_effect=compile_negative),
                  redirect_stdout(io.StringIO()) as output):
                api.run_probes('1.99.1', directory, {})
            return commands, output.getvalue()

    def test_every_positive_and_negative_runs(self):
        commands, output = self.invoke()
        self.assertEqual(len(commands), 117)
        self.assertIn('--locked', commands[0])
        self.assertIn('--offline', commands[0])
        self.assertTrue(all(c[1] == '+1.99.1' for c in commands))
        self.assertEqual(output.count('AES_API_CASE:'), 58)
        self.assertIn('AES_API_PASS: 1.99.1 58 paired probes', output)

    def test_positive_failure_propagates(self):
        with self.assertRaises(RuntimeError):
            self.invoke(positive_fails=True)

    def test_reported_dependency_layout_and_private_root(self):
        commands, _ = self.invoke(split_layout=True)
        self.assertTrue(any(arg.startswith('dependency=') and arg.endswith('/core/123/out')
                            for arg in commands[1]))
        with self.assertRaisesRegex(ValueError, 'non-private'):
            self.invoke(escaped=True)

    def test_wrong_negative_error_fails(self):
        with self.assertRaises(ValueError):
            self.invoke(wrong_negative=True)

    def test_missing_artifact_fails(self):
        with self.assertRaises(ValueError):
            self.invoke(missing_artifact=True)


class KaniTests(unittest.TestCase):
    def test_inventory_is_production_and_dependency_free(self):
        kani.policy()

    def test_summary_is_exact_and_unique(self):
        self.assertTrue(kani.successful(kani.SUMMARY))
        for text in ('No harnesses', kani.SUMMARY + '\n' + kani.SUMMARY,
                     'Complete - 2 successfully verified harnesses, 0 failures, 2 total.',
                     kani.SUMMARY + '\nVERIFICATION:- FAILED'):
            self.assertFalse(kani.successful(text))

    def invoke(self, output=None, bad_version=False, failure=False):
        commands = []

        def run(command, _env):
            commands.append(command)
            if command[-1] == '--version':
                return 'wrong' if bad_version else 'Kani Rust Verifier 0.68.0 (cargo plugin)\nCBMC 6.11.0'
            if failure:
                raise RuntimeError('verifier failed')
            return kani.SUMMARY if output is None else output

        with (patch.object(kani.sys, 'argv', ['check-aes-kani.py']),
              patch.object(kani.verifier, 'tool', return_value={'version': '0.68.0', 'execution_toolchain': '1.90.0'}),
              patch.object(kani.verifier, 'environment', return_value={}),
              patch.object(kani.verifier.cargo_environment, 'private_directory', return_value=nullcontext('/tmp')),
              patch.object(kani.verifier, 'run', side_effect=run), redirect_stdout(io.StringIO()) as captured):
            kani.main()
        return commands, captured.getvalue()

    def test_five_exact_harnesses_execute(self):
        commands, output = self.invoke()
        self.assertEqual(len(commands), 6)
        self.assertEqual([c[-2:] for c in commands[1:]],
                         [['proofs::' + n, '--exact'] for n in kani.HARNESSES])
        self.assertIn(kani.MARKER, output)

    def test_failure_or_bad_identity_never_passes(self):
        for kwargs in ({'output': ''}, {'bad_version': True}, {'failure': True}):
            with self.subTest(kwargs=kwargs), self.assertRaises((ValueError, RuntimeError)):
                self.invoke(**kwargs)

    def test_policy_only_never_executes(self):
        with (patch.object(kani.sys, 'argv', ['check-aes-kani.py', '--policy-only']),
              patch.object(kani.verifier, 'run') as run, redirect_stdout(io.StringIO()) as output):
            kani.main()
        run.assert_not_called()
        self.assertIn('NOT executed', output.getvalue())


class MutationTests(unittest.TestCase):
    def test_population_and_nonvacuous_anchors(self):
        self.assertEqual(len(mutation.MUTATIONS), 18)
        self.assertEqual(len({m[0] for m in mutation.MUTATIONS}), 18)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            mutation.prepare(directory)
            for name, relative, old, new, _selection in mutation.MUTATIONS:
                source = (directory / relative).read_text()
                self.assertNotEqual(mutation.mutate(source, old, new), source, name)
            self.assertFalse((directory / 'src/aes/fault_integrity').exists())
            self.assertFalse((directory / 'research').exists())

    def test_missing_duplicate_or_unchanged_anchor_fails(self):
        for source, old, new in [('abc', 'd', 'x'), ('aa', 'a', 'b'), ('abc', 'a', 'a')]:
            with self.assertRaises(ValueError):
                mutation.mutate(source, old, new)

    def test_only_named_assertion_failure_is_a_kill(self):
        output = 'running 1 test\ntest expected ... FAILED\nassertion failed: wrong value\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;'
        good = SimpleNamespace(returncode=101, stdout=output, stderr='')
        self.assertTrue(mutation.rejected(good, 'expected'))
        for result in (
            SimpleNamespace(returncode=0, stdout=output, stderr=''),
            SimpleNamespace(returncode=-6, stdout=output, stderr=''),
            SimpleNamespace(returncode=101, stdout='', stderr='could not compile'),
            SimpleNamespace(returncode=101, stdout=output.replace('expected', 'other'), stderr=''),
            SimpleNamespace(returncode=101, stdout=output.replace('assertion', 'panic'), stderr=''),
            SimpleNamespace(returncode=101, stdout=output.replace('running 1 test', 'running 0 tests'), stderr=''),
        ):
            self.assertFalse(mutation.rejected(result, 'expected'))

    def test_compile_failure_aborts_campaign_before_any_kill(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source_before = (mutation.ROOT / 'crates/brynja-cipher-aes/src/aes/portable/field.rs').read_text()

            def run(command, *_args):
                if '--no-run' in command:
                    raise RuntimeError('mutant does not compile')
                if 'generate-lockfile' in command:
                    return ''
                count = 4 if 'aes_wide_kat' in command else (6 if '--test' in command else 17)
                return f'test result: ok. {count} passed; 0 failed; 0 ignored;'

            with (patch.object(mutation.verifier, 'environment', return_value={}),
                  patch.object(mutation.verifier, 'run', side_effect=run),
                  patch.object(mutation.subprocess, 'run') as execute,
                  self.assertRaises(RuntimeError)):
                mutation.campaign(directory, '1.99.1')
            execute.assert_not_called()
            self.assertEqual((directory / 'src/aes/portable/field.rs').read_text(), source_before)

    def test_surviving_mutant_aborts_and_restores_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source_before = (mutation.ROOT / 'crates/brynja-cipher-aes/src/aes/portable/field.rs').read_text()

            def run(command, *_args):
                if '--no-run' in command or 'generate-lockfile' in command:
                    return ''
                count = 4 if 'aes_wide_kat' in command else (6 if '--test' in command else 17)
                return f'test result: ok. {count} passed; 0 failed; 0 ignored;'

            with (patch.object(mutation.verifier, 'environment', return_value={}),
                  patch.object(mutation.verifier, 'run', side_effect=run),
                  patch.object(mutation.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='passed', stderr='')),
                  self.assertRaises(ValueError)):
                mutation.campaign(directory, '1.99.1')
            self.assertEqual((directory / 'src/aes/portable/field.rs').read_text(), source_before)


if __name__ == '__main__':
    unittest.main()
