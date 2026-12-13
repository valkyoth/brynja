"""Runner regressions for the AES owner and operation cleanup checks."""

from contextlib import nullcontext, redirect_stdout
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


owner = load('check-aes-owner-cleanup')
operation = load('check-aes-operation-cleanup')


class OwnerCodegenTests(unittest.TestCase):
    @staticmethod
    def fixture(panic):
        # Synthetic parser regression fixture, not claimed compiler evidence.
        destructor = '@_RNvXs1_NtCs7Vl0w07Jv9F_11brynja_core13secret_memoryNtB5_17OwnedSecretRegionNtNtNtCskADBYZwJmSU_4core3ops4drop4Drop4drop'
        body = ('start:\n  %owner = alloca [16 x i8], align 8\n'
                '  store ptr %0, ptr %owner, align 8\n'
                '  %2 = getelementptr inbounds i8, ptr %owner, i64 8\n'
                '  store i64 %1, ptr %2, align 8\n')
        if panic == 'unwind':
            body += ('  invoke void %observer(ptr %owner)\n'
                     '    to label %normal unwind label %cleanup\nnormal:\n')
        else:
            body += '  call void %observer(ptr %owner)\n'
        body += f'  call void {destructor}(ptr %owner)\n  ret void\n'
        if panic == 'unwind':
            body += ('cleanup:\n  %3 = landingpad { ptr, i32 }\n  cleanup\n'
                     f'  call void {destructor}(ptr %owner)\n  resume {{ ptr, i32 }} %3\n')
        text = 'target triple = "x86_64-unknown-linux-gnu"\n'
        for name in owner.PROBES:
            text += f'define void @_RNvCsTest_24brynja_aes_owner_cleanup{len(name)}{name}(ptr %0, i64 %1, ptr %observer) {{\n{body}}}\n'
        return text

    def test_build_policy(self):
        owner.policy()

    def test_both_exit_models_and_all_negative_controls(self):
        for panic in ('abort', 'unwind'):
            llvm = self.fixture(panic)
            self.assertEqual(owner.check(llvm, panic), 7)
            self.assertEqual(owner.negative_controls(llvm, panic), 12)

    def test_wrong_panic_profile_or_missing_probe_fails(self):
        for text, panic in ((self.fixture('abort'), 'unwind'),
                            (self.fixture('unwind'), 'abort'),
                            (self.fixture('abort').replace('key_drop', 'unknown_key'), 'abort')):
            with self.assertRaises(ValueError):
                owner.check(text, panic)

    def test_every_named_owner_is_required(self):
        for probe in owner.PROBES:
            # Preserve other probes, including aliases with shared bodies.
            suffix = str(len(probe)) + probe
            text = self.fixture('abort').replace(suffix + '(', suffix + '_missing(')
            with self.subTest(probe=probe), self.assertRaises(ValueError):
                owner.check(text, 'abort')


class OperationCodegenTests(unittest.TestCase):
    CLEAR = '@_RNvNtCsTest_11brynja_core13secret_memory18clear_owned_region'
    OWNER_CLEAR = '@_RNvMs0_NtCsTest_11brynja_core13secret_memoryNtB5_17OwnedSecretRegion5clear'

    @classmethod
    def fixture(cls, panic):
        # Synthetic graphs test the checker, never counted as compiler evidence.
        symbols = {role: '_ZN13brynja_crypto3aes' + str(len(owner)) + owner +
                   str(len(method)) + method + '17h0123456789abcdefE'
                   for role, (owner, method) in operation.METHODS.items()}
        text = 'target triple = "x86_64-unknown-linux-gnu"\n'
        for role, symbol in symbols.items():
            args = ''
            body = 'start:\n'
            if role.endswith('-clear'):
                args = 'ptr %self.0, i64 %self.1'
                body += f'  tail call void {cls.OWNER_CLEAR}(ptr %self.0, i64 %self.1)\n'
            elif role in ('encrypt', 'decrypt', 'cached-encrypt', 'cached-decrypt'):
                target = 'cached-secret' if role.startswith('cached-') else 'secret'
                body += f'  call void @{symbols[target]}()\n'
            else:
                pointers = {f'%{name}' + (f'.i{n}' if count > 1 else ''): size
                            for name, (size, count) in operation.ROLES[role].items() for n in range(count)}
                if role in ('secret', 'cached-secret', 'cached-new'):
                    body += '  %destination = alloca [24 x i8], align 8\n'
                for pointer, size in pointers.items():
                    body += f'  {pointer} = alloca [{size} x i8], align 1\n'
                    body += f'  call void @llvm.lifetime.start.p0(ptr {pointer})\n'
                    body += f'  store i8 1, ptr {pointer}, align 1\n'
                if role in ('public', 'secret', 'cached-new'):
                    if role == 'cached-new' and panic == 'unwind':
                        body += f'  invoke void @{symbols["expand"]}()\n    to label %normal unwind label %cleanup\nnormal:\n'
                    else:
                        body += f'  call void @{symbols["expand"]}()\n'
                if role in ('public', 'secret', 'cached-public', 'cached-secret'):
                    if panic == 'unwind':
                        body += f'  invoke void @{symbols["rounds"]}()\n    to label %normal unwind label %cleanup\nnormal:\n'
                    else:
                        body += f'  call void @{symbols["rounds"]}()\n'
                clears = ''.join(f'  call i8 {cls.CLEAR}(ptr {pointer}, i64 {size})\n'
                                 f'  call void @llvm.lifetime.end.p0(ptr {pointer})\n'
                                 for pointer, size in pointers.items())
                body += clears
                if panic == 'unwind' and role in ('public', 'secret', 'cached-public', 'cached-secret', 'cached-new'):
                    body += '  ret void\ncleanup:\n  %ex = landingpad { ptr, i32 }\n  cleanup\n'
                    body += clears + '  resume { ptr, i32 } %ex\n'
            if not body.endswith(' %ex\n'):
                body += '  ret void\n'
            text += f'define void @{symbol}({args}) {{\n{body}}}\n'
        return text

    def test_both_graphs_and_all_mutants(self):
        for panic in ('abort', 'unwind'):
            selected = operation.check(self.fixture(panic), panic)
            self.assertEqual(len(selected), 14)
            self.assertEqual(operation.negative_controls(selected), 75)

    def test_wrong_target_profile_population_and_call_edges(self):
        good = self.fixture('abort')
        mutants = [good.replace('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu'),
                   good.replace('Aes128Key5clear', 'Aes128Key5other'),
                   good.replace('%previous.i3 = alloca [16 x i8]', '%missing = alloca [16 x i8]'),
                   good.replace('call void @_ZN13brynja_crypto3aes9Aes128Key9transform',
                                'call void @wrong_transform')]
        for mutant in mutants:
            with self.assertRaises(ValueError):
                operation.check(mutant, 'abort')
        with self.assertRaises(ValueError):
            operation.check(good, 'unwind')
        with self.assertRaises(ValueError):
            operation.check(good, 'unknown')

    def test_unwind_edge_cannot_bypass_clearing(self):
        good = self.fixture('unwind')
        mutant = good.replace('cleanup:\n', 'cleanup:\n  resume { ptr, i32 } undef\n')
        with self.assertRaises(ValueError):
            operation.check(mutant, 'unwind')

    def test_cached_operation_cannot_reexpand(self):
        good = self.fixture('abort')
        selected = operation.select(good)
        for role in ('cached-secret', 'cached-public'):
            body = selected[role][2]
            changed = body.replace('start:', 'start:\n  call void @' + selected['expand'][0] + '()')
            with self.assertRaisesRegex(ValueError, 're-expands'):
                operation.check(good.replace(body, changed), 'abort')

    def test_public_error_branch_cannot_return_with_live_scratch(self):
        body = operation.select(self.fixture('abort'))['public'][2]
        body = body.replace('  call i8 ' + self.CLEAR, '  br i1 %error, label %bad, label %good\nbad:\n  ret void\ngood:\n  call i8 ' + self.CLEAR, 1)
        with self.assertRaises(ValueError):
            operation.check_body(body, 'public')

    def test_multiple_shift_lifetimes_checked_independently(self):
        body = operation.select(self.fixture('abort'))['rounds'][2]
        for index in range(4):
            changed = body.replace(f'{self.CLEAR}(ptr %previous.i{index}, i64 16)',
                                   f'{self.CLEAR}(ptr %previous.i{index}, i64 15)')
            with self.assertRaises(ValueError):
                operation.check_body(changed, 'rounds')

    def test_repeated_lifetime_must_clear_every_iteration(self):
        body = ('start:\n  %word = alloca [4 x i8], align 1\n  br label %loop\nloop:\n'
                '  call void @llvm.lifetime.start.p0(ptr %word)\n'
                '  store i8 1, ptr %word, align 1\n'
                f'  call i8 {self.CLEAR}(ptr %word, i64 4)\n'
                '  call void @llvm.lifetime.end.p0(ptr %word)\n'
                '  br i1 %again, label %loop, label %done\ndone:\n  ret void\n')
        operation.check_body(body, 'expand')
        with self.assertRaises(ValueError):
            operation.check_body(body.replace(f'  call i8 {self.CLEAR}(ptr %word, i64 4)\n', ''), 'expand')

    def test_clear_rejects_abi_unknown_instruction_and_extra_calls(self):
        _, args, body = operation.select(self.fixture('abort'))['key-clear']
        for new_args, new_body in ((args.replace('i64', 'i32'), body),
                                   (args, body.replace('  ret void', '  fence seq_cst\n  ret void')),
                                   (args, body.replace('  ret void', '  call void @unexpected()\n  ret void'))):
            with self.assertRaises(ValueError):
                operation.check_clear(new_args, new_body)

    def test_vacuous_mutation_is_rejected(self):
        selected = operation.select(self.fixture('abort'))
        name, args, body = selected['public']
        selected['public'] = name, args, body.replace('clear_owned_region', 'other_owned_region')
        with self.assertRaises(ValueError):
            operation.negative_controls(selected)

    def test_driver_runs_only_four_scoped_configurations(self):
        with (patch.object(operation.sys, 'argv', ['check-aes-operation-cleanup.py']),
              patch.object(operation.verifier.cargo_environment, 'private_directory', return_value=nullcontext('/tmp')),
              patch.object(operation, 'collect') as collect, redirect_stdout(io.StringIO()) as output):
            operation.main()
        self.assertEqual([call.args[1:] for call in collect.call_args_list],
                         [(compiler, panic) for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        self.assertIn(operation.MARKER, output.getvalue())

    def test_driver_failure_cannot_emit_completion(self):
        with (patch.object(operation.sys, 'argv', ['check-aes-operation-cleanup.py']),
              patch.object(operation.verifier.cargo_environment, 'private_directory', return_value=nullcontext('/tmp')),
              patch.object(operation, 'collect', side_effect=RuntimeError('compiler failed')),
              redirect_stdout(io.StringIO()) as output, self.assertRaises(RuntimeError)):
            operation.main()
        self.assertNotIn(operation.MARKER, output.getvalue())
