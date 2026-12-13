"""AES runner, proof and owner bindings for the verification registry."""

import hashlib
import tomllib

from verification_runner_inventory import (
    ROOT, aes_consumer_tests, aes_dataflow_tests, aes_runner_tests,
    aes_timing_tests, aes_wide_timing_tests, wide_operation_tests,
)


class AesRegistryCases:
    def test_aes_initial_checks_pin_harnesses_and_counts(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        expected = {'standalone-archive-identity': 0, 'vectors': 6, 'rounds-and-faults': 17, 'msrv-vectors': 6,
                    'ownership': 11, 'optimized-vectors': 6, 'no-std-thumb': 0,
                    'asan-vectors': 6, 'miri-ownership': 1, 'asan-faults': 17,
                    'miri-public': 1, 'differential': 1, 'field-layout-proof': 0,
                    'api-msrv': 0, 'api-current': 0, 'mutation-controls': 0,
                    'owner-dispatch': 0, 'operation-cleanup': 0, 'owner-contract': 0,
                    'downstream': 0, 'downstream-matrix': 0, 'timing-screen': 0,
                    'dataflow-review': 0, 'aarch64-dataflow-review': 0, 'aarch64-linked-helpers-review': 0, 'provider-native': 51, 'provider-msrv': 51,
                    'provider-asan': 51, 'provider-miri': 51, 'provider-api-current': 0,
                    'provider-api-msrv': 0, 'provider-no-std': 0, 'provider-docs': 1, 'provider-packaged': 0,
                    'wide-vectors': 8, 'wide-msrv-vectors': 8, 'wide-optimized-vectors': 8,
                    'wide-asan-vectors': 8, 'wide-miri-ownership': 2,
                    'wide-api-msrv': 0, 'wide-api-current': 0,
                    'wide-kat': 4, 'wide-msrv-kat': 4, 'wide-optimized-kat': 4,
                    'wide-asan-kat': 4, 'wide-differential': 2, 'wide-operation-cleanup': 0,
                    'wide-timing-screen': 0, 'packaged-portable': 0,
                    'avs-msrv-direct': 12, 'avs-msrv-facade': 12,
                    'avs-current-direct': 12, 'avs-current-facade': 12,
                    'packaged-diff-msrv-direct': 8, 'packaged-diff-msrv-facade': 8,
                    'packaged-diff-current-direct': 8, 'packaged-diff-current-facade': 8,
                    'packaged-fixed-random-msrv': 4, 'packaged-fixed-random-current': 4,
                    'packaged-fixed-random-arm-msrv': 4, 'packaged-fixed-random-arm-current': 4,
                    'packaged-arm-native-msrv': 0, 'packaged-arm-native-current': 0,
                    'packaged-linked-msrv': 0, 'packaged-linked-current': 0,
                    'packaged-lifecycle-msrv': 0, 'packaged-lifecycle-current': 0}
        for endpoint in ('msrv', 'current'):
            expected[f'riscv-qemu-{endpoint}'] = 148
            expected[f'riscv-linked-{endpoint}'] = 0
            expected[f'riscv-startup-{endpoint}'] = 0
            for route in ('direct', 'facade'):
                for mode, admission in (('native', 'static'), ('arm-qemu', 'static'), ('arm-qemu', 'hosted')):
                    expected[f'roundtrip-{mode}-{admission}-{endpoint}-{route}'] = 6
                expected[f'riscv-avs-{endpoint}-{route}'] = 12
                expected[f'riscv-oracle-{endpoint}-{route}'] = 8
                expected[f'riscv-no-std-{endpoint}-{route}'] = 0
            expected[f'accelerated-arm-startup-{endpoint}'] = 0
            expected[f'accelerated-arm-hosted-startup-{endpoint}'] = 0
            expected[f'accelerated-x86-startup-{endpoint}'] = 0
            expected[f'accelerated-public-linked-{endpoint}'] = 0
            expected[f'accelerated-secret-linked-{endpoint}'] = 0
            expected[f'accelerated-ephemeral-linked-{endpoint}'] = 0
            expected[f'accelerated-ephemeral-public-linked-{endpoint}'] = 0
            expected[f'accelerated-lifecycle-linked-{endpoint}'] = 0
            for admission in ('static', 'hosted'):
                expected[f'accelerated-arm-cleanup-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-constructors-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-cached-{admission}-{endpoint}'] = 0
                expected[f'accelerated-arm-ephemeral-{admission}-{endpoint}'] = 0
            for mode, admission in (('native', 'static'), ('arm-qemu', 'static'), ('arm-qemu', 'hosted')):
                expected[f'accelerated-linked-{mode}-{admission}-{endpoint}'] = 0
            for route in ('direct', 'facade'):
                for admission, mode, suite in (('static', 'native', 'avs'),
                                                ('static', 'native', 'differential'),
                                                ('static', 'arm-qemu', 'avs'),
                                                ('hosted', 'arm-qemu', 'avs')):
                    expected[f'accelerated-{suite}-{admission}-{mode}-{endpoint}-{route}'] = 8 if suite == 'differential' else 12
            expected[f'execution-api-{endpoint}'] = 0
            for mode in ('native', 'arm-qemu'):
                expected[f'hosted-{mode}-{endpoint}'] = 6
                expected[f'dit-{mode}-{endpoint}'] = 11 if mode == 'arm-qemu' else 4
            for mode in ('native', 'baseline', 'arm-qemu'):
                expected[f'static-{mode}-{endpoint}'] = 7 if mode == 'baseline' else 26
            for arch in ('x86', 'arm-qemu'):
                expected[f'kernel-{arch}-{endpoint}'] = 5
                expected[f'expansion-{arch}-{endpoint}'] = 10
            for profile, count in (('minimal', 32), ('all', 186)):
                expected[f'feature-{endpoint}-{profile}-test'] = count
                expected[f'feature-{endpoint}-{profile}-doc'] = 0
        for route in ('direct', 'facade'):
            expected[f'accelerated-sanitizers-{route}'] = 26
            for compiler in ('msrv', 'current'):
                expected[f'accelerated-no-std-{route}-{compiler}'] = 0
                expected[f'performance-fixture-{route}-{compiler}'] = 4
                expected[f'accelerated-timing-fixture-{route}-{compiler}'] = 4
                expected[f'timing-controls-fixture-{route}-{compiler}'] = 8
                expected[f'timing-dispatch-fixture-{route}-{compiler}'] = 10
                expected[f'timing-batch-fixture-{route}-{compiler}'] = 10
                expected[f'timing-crossover-fixture-{route}-{compiler}'] = 13
        self.assertEqual(set(checks), set(expected))
        for name, count in expected.items():
            check = checks[name]
            for field in ('component', 'id', 'category'):
                self.assertRegex(check[field], r'^[a-z0-9_-]+$')
            input_group = ('aes-leaf-identity' if name == 'standalone-archive-identity' else
                           'aes-kernel-candidate' if name.startswith('kernel-') else
                           'aes-packaged' if name.startswith(('packaged-', 'avs-')) else 'aes-build')
            self.assertIn(input_group, check['inputs'])
            self.assertNotIn('--workspace', check['command'])
            if check['command'][0] == 'cargo':
                command = check['command']
                if name.startswith('feature-'):
                    _, endpoint, profile, action = name.split('-')
                    version = '1.90.0' if endpoint == 'msrv' else '1.99.1'
                    flag = '--no-default-features' if profile == 'minimal' else '--all-features'
                    self.assertEqual(command, ['cargo', '+'+version, action, '--locked', '--offline',
                                             '-p', 'brynja-cipher-aes', '-p', 'brynja-universal-hash-ghash', '-p', 'brynja-aead-gcm',
                                             '-p', 'brynja-crypto', '-p', 'brynja', flag]
                                     + (['--no-deps'] if action == 'doc' else []))
                    self.assertIn('aes-feature-integration', check['inputs'])
                    self.assertEqual(self.registry['groups']['aes-feature-integration']['paths'],
                                     ['Cargo.toml', 'Cargo.lock', 'crates'])
                    self.assertIn('LD_LIBRARY_PATH', check['reject_environment'])
                    if action == 'doc':
                        self.assertEqual(check['success']['contains'], ['Generated'])
                    self.assertEqual(check['success'].get('allow_ignored', False),
                                     action == 'test' and profile == 'all')
                else:
                    self.assertIn('--features', command)
                    features = 'hazmat-aes-block,external-key-provider' if name.startswith('provider-') else 'hazmat-aes-block'
                    self.assertEqual(command[command.index('--features') + 1], features)
            if count:
                self.assertEqual(check['success']['exact_tests'], count)
                self.assertEqual(check['success']['minimum_tests'], count)
            self.assertIn('RUSTC_WRAPPER', check['reject_environment'])
        self.assertEqual(checks['rounds-and-faults']['command'][-2:], ['--lib', 'aes::'])
        self.assertEqual(checks['ownership']['command'][-2:], ['--doc', 'aes::'])
        for name in ('wide-vectors', 'wide-msrv-vectors', 'wide-optimized-vectors',
                     'wide-asan-vectors', 'wide-miri-ownership'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes_wide')
        for name, version in (('wide-api-msrv', '1.90.0'), ('wide-api-current', '1.99.1')):
            self.assertEqual(checks[name]['command'], ['python3', 'scripts/aes/check-aes-wide-api.py', version])
            self.assertEqual(checks[name]['success']['unique_lines'], [f'AES_WIDE_API_PASS: {version} 76 paired probes'])
        self.assertIn('crates/brynja-crypto/tests/aes_wide.rs', self.registry['groups']['aes-build']['paths'])
        for name in ('wide-kat', 'wide-msrv-kat', 'wide-optimized-kat', 'wide-asan-kat'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes_wide_kat')
            self.assertEqual(command[-2:], ['--', '--nocapture'])
            self.assertEqual(checks[name]['success']['unique_lines'],
                             ['AES192_KAT_RECORDS: 700', 'AES256_KAT_RECORDS: 810'])
        oracle = checks['wide-differential']
        for name, suite in (('wide-differential', 'wide'), ('differential', '128')):
            registered = checks[name]
            self.assertEqual(registered['command'], ['python3', 'scripts/aes/check-aes-differential.py', suite])
            self.assertIn('aes-differential-runner', registered['inputs'])
            self.assertIn('BRYNJA_OPENSSL', registered['reject_environment'])
            for variable in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'OPENSSL_ia32cap'):
                self.assertIn(variable, registered['reject_environment'])
            self.assertIn('Independent oracle SHA-256:', registered['success']['contains'])
            self.assertIn('AES differential executable identity: unchanged; shared libraries not measured', registered['success']['unique_lines'])
        self.assertEqual(oracle['success']['unique_lines'],
                         ['AES differential executable identity: unchanged; shared libraries not measured'] +
                         [f'AES{bits}_{cache}OPENSSL_COMPARISONS: 4096' for bits in (192, 256) for cache in ('', 'CACHED_')])
        self.assertIn('aes-oracle', oracle['inputs'])
        self.assertEqual(checks['miri-ownership']['command'][-3:],
                         ['output_outlives_key_and_explicit_clear_preserves_canaries', '--', '--exact'])
        for name in ('vectors','msrv-vectors','optimized-vectors','asan-vectors'):
            command = checks[name]['command']
            self.assertEqual(command[command.index('--test') + 1], 'aes128')
        sanitizer = checks['asan-vectors']
        self.assertEqual(sanitizer['command'][:3], ['cargo', '+nightly-2026-09-11', 'test'])
        self.assertEqual(sanitizer['environment']['RUSTFLAGS'], '-Zsanitizer=address')
        self.assertEqual(sanitizer['environment']['ASAN_OPTIONS'], 'detect_leaks=1:halt_on_error=1:exitcode=1')
        self.assertEqual(sanitizer['environment']['LSAN_OPTIONS'], 'exitcode=23')
        self.assertEqual(sanitizer['environment']['CARGO_ENCODED_RUSTFLAGS'], '')
        self.assertIn('asan-tools', sanitizer['inputs'])
        miri = checks['miri-ownership']
        self.assertEqual(miri['command'][:4], ['cargo', '+nightly-2026-09-11', 'miri', 'test'])
        self.assertEqual(miri['environment']['MIRIFLAGS'], '-Zmiri-report-progress=10000000')
        self.assertIn('miri-tools', miri['inputs'])
        for check in (sanitizer, miri):
            self.assertEqual(check['platform'], 'linux-x86_64')
            self.assertEqual(check['environment']['RUSTUP_AUTO_INSTALL'], '0')

        self.assertEqual(checks['asan-faults']['environment'], sanitizer['environment'])
        self.assertEqual(checks['asan-faults']['command'][-4:],
                         ['--lib', '--target', 'x86_64-unknown-linux-gnu', 'aes::'])
        self.assertEqual(checks['miri-public']['environment'], miri['environment'])
        self.assertEqual(checks['miri-public']['command'][-3:],
                         ['public_ciphertext_commit_preserves_inputs_and_canaries', '--', '--exact'])
        oracle = checks['differential']
        self.assertEqual(oracle['command'], ['python3', 'scripts/aes/check-aes-differential.py', '128'])
        self.assertEqual(oracle['success']['unique_lines'], ['AES differential executable identity: unchanged; shared libraries not measured', 'AES_OPENSSL_COMPARISONS: 4096', 'AES_CACHED_OPENSSL_COMPARISONS: 4096'])
        self.assertIn('aes-oracle', oracle['inputs'])
        self.assertEqual(self.registry['groups']['aes-oracle']['tools'], [{'program': 'openssl'}])

    def test_aes_downstream_binding_and_dependency_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'downstream')
        consumer = aes_consumer_tests.consumer
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-consumer.py'])
        self.assertEqual(check['success']['contains'], ['AES downstream: PASS;'])
        self.assertEqual(check['success']['unique_lines'], [consumer.MARKER] + [
            f'AES_DOWNSTREAM_HOST: {compiler} {route} {profile} 21 exact tests'
            for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES for profile in ('debug', 'release')
        ] + [f'AES_DOWNSTREAM_TARGET: {compiler} {route} thumbv7em-none-eabi compile-only'
             for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES] + consumer.FEATURE_MARKERS)
        self.assertTrue({'aes-build', 'aes-consumer', 'current-public-api-compiler', 'hkdf-msrv'} <= set(check['inputs']))
        tools = self.registry['groups']['current-public-api-compiler']['tools']
        self.assertEqual({(t['program'], t['toolchain']) for t in tools},
                         {(program, consumer.CURRENT_TOOLCHAINS[-1]) for program in ('cargo', 'rustc')})
        paths = self.registry['groups']['aes-consumer']['paths']
        for name in consumer.FACADE:
            self.assertIn('crates/' + name, paths)
        for name in consumer.FILES:
            self.assertIn('assurance/aes-public-api/' + name, paths)
        for name in ('scripts/aes/check-aes-consumer.py', 'scripts/aes/test-aes-consumer.py',
                     'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(name, paths)

    def test_aes_consumer_matrix_exact_compilers_and_population(self):
        for group in ('aes-runner', 'aes-provider', 'aes-consumer', 'aes-packaged'):
            paths = set(self.registry['groups'][group]['paths'])
            self.assertTrue({'Cargo.toml', 'rust-toolchain.toml',
                             'scripts/repository/rust_toolchains.py'} <= paths, group)
            if group in ('aes-consumer', 'aes-packaged'):
                self.assertIn('scripts/ci/check-rust-version-matrix.sh', paths)
        consumer = aes_consumer_tests.consumer
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'downstream-matrix')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-consumer.py', '--matrix'])
        self.assertIn('hkdf-public-api-matrix', check['inputs'])
        tools = self.registry['groups']['hkdf-public-api-matrix']['tools']
        self.assertEqual({(t['program'], t['toolchain']) for t in tools},
                         {(program, compiler) for compiler in consumer.MATRIX for program in ('cargo', 'rustc')})
        self.assertEqual(check['success']['unique_lines'], [consumer.MATRIX_MARKER] + [
            f'AES_DOWNSTREAM_HOST: {compiler} {route} {profile} 21 exact tests'
            for compiler in consumer.MATRIX for route in consumer.ROUTES for profile in ('debug', 'release')
        ] + [f'AES_DOWNSTREAM_TARGET: {compiler} {route} thumbv7em-none-eabi compile-only'
             for compiler in consumer.CURRENT_TOOLCHAINS for route in consumer.ROUTES] + consumer.FEATURE_MARKERS)

    def test_aes_timing_scope_and_full_input_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'timing-screen')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-timing.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertIn(aes_timing_tests.timing.MARKER, check['success']['unique_lines'])
        self.assertTrue({'aes-build', 'aes-timing', 'aes-oracle', 'compiler', 'hash-core'} <= set(check['inputs']))
        paths = self.registry['groups']['aes-timing']['paths']
        for path in ('assurance/aes-timing/Cargo.toml', 'assurance/aes-timing/Cargo.lock',
                     'assurance/aes-timing/src', 'scripts/aes/check-aes-timing.py',
                     'scripts/aes/test-aes-timing.py', 'scripts/hmac/hmac_timing.py',
                     'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(path, paths)

    def test_aes_wide_timing_scope_and_full_input_closure(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'wide-timing-screen')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-wide-timing.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertEqual(check['success']['unique_lines'], ['Independent AES wide timing preflight: PASS',
                         aes_wide_timing_tests.timing.MARKER,
                         'Observation only; not constant-time, cache, cross-target or independent qualification'])
        self.assertTrue({'aes-build', 'aes-timing', 'aes-wide-timing', 'aes-oracle', 'compiler', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(set(self.registry['groups']['aes-wide-timing']['paths']), {
            'scripts/aes/check-aes-wide-timing.py', 'scripts/aes/test-aes-wide-timing.py'})
        self.assertIn('assurance/aes-timing/src', self.registry['groups']['aes-timing']['paths'])
        self.assertIn('PYTHONOPTIMIZE', check['reject_environment'])
        self.assertGreaterEqual(check['log_bytes'], 4 * 1024 * 1024)

    def test_aes_proof_and_diagnostic_bindings(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        proof = checks['field-layout-proof']
        self.assertEqual(proof['command'], ['python3', 'scripts/aes/check-aes-kani.py'])
        self.assertEqual(proof['success']['unique_lines'], [aes_runner_tests.kani.MARKER])
        self.assertTrue({'kani-tools', 'kani-setup', 'aes-proof'} <= set(proof['inputs']))
        for name, version, tool in [('api-msrv', '1.90.0', 'hkdf-msrv'), ('api-current', '1.99.1', 'compiler')]:
            check = checks[name]
            self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-api.py', version])
            self.assertEqual(check['success']['unique_lines'], [f'AES_API_PASS: {version} 58 paired probes'])
            self.assertTrue({tool, 'aes-build', 'aes-runner'} <= set(check['inputs']))
        for group in ('aes-proof', 'aes-runner'):
            paths = self.registry['groups'][group]['paths']
            for path in ('scripts/aes/test-aes-runners.py', 'scripts/hmac/hmac_verifiers.py',
                         'scripts/repository/facade_cargo_environment.py'):
                self.assertIn(path, paths)
            self.assertTrue(all((ROOT / path).exists() for path in paths))

    def test_aes_nist_fixture_integrity_and_package_inclusion(self):
        directory = ROOT / 'crates/brynja-crypto/tests/fixtures/aes128'
        expected = {
            'ECBGFSbox128.rsp': '8fd29513660c25497cd7a491792b8d16bb209d1a176fa5294ec65d1e71db9b20',
            'ECBKeySbox128.rsp': '4e1f2d023fd7f1c23e9296c0ced224021c0dc83d6259099869e578daa54bbdec',
            'ECBVarKey128.rsp': 'f2af24115a5e5e3b1e050b9652ca49d8027632f0c663fb1db89ba22bd3878b1f',
            'ECBVarTxt128.rsp': '0f293b0d0b5958e67403b838f771f9bb78ed413bbce1ec62229331ca0a19b244',
        }
        self.assertEqual({p.name for p in directory.glob('*.rsp')}, set(expected))
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        manifest = tomllib.loads((ROOT / 'crates/brynja-crypto/Cargo.toml').read_text())
        self.assertIn('tests/fixtures/aes128/*', manifest['package']['include'])
        self.assertIn('crates/brynja-crypto/tests/fixtures/aes128',
                      self.registry['groups']['aes-build']['paths'])

    def test_wide_aes_fixtures_and_package_inclusion(self):
        expected = {
            (192, 'ECBGFSbox192.rsp'): 'bee6349ecc3ab031db9b6effc3632f54ddd49287d27257693261972c35abb1db',
            (192, 'ECBKeySbox192.rsp'): '0e08371b787b8e1663f92c8941f4cb60d9afc558fd1f25c4b0e29e43772cfc38',
            (192, 'ECBVarKey192.rsp'): '4d6a3d6f8e4e5d6745f37b0c41191e25f029c32810e69288919d7e85a081944a',
            (192, 'ECBVarTxt192.rsp'): 'a41f30d494e25a2a6618d4dfd0ca0b33fe563fe1efeb8529134ab602ac2d9a28',
            (256, 'ECBGFSbox256.rsp'): '6669478d69cd45d4f64549bb3c78389a0fb01eae149d804a8cccc9713ea0d511',
            (256, 'ECBKeySbox256.rsp'): '323077de259a06dcb2abf389d4e60cd3399d8608e6253504b103a4ce68b08171',
            (256, 'ECBVarKey256.rsp'): 'ae2de0c7f11b8d52867db67a17521e8ef9eaa047febe22339ececb2d02c15329',
            (256, 'ECBVarTxt256.rsp'): '6541ad108a78256d6ddefe34283c3037112f893626daf7acfab9cca278196c1c',
        }
        manifest = tomllib.loads((ROOT / 'crates/brynja-crypto/Cargo.toml').read_text())
        for bits in (192, 256):
            relative = f'crates/brynja-crypto/tests/fixtures/aes{bits}'
            directory = ROOT / relative
            self.assertEqual({p.name for p in directory.iterdir()}, {'README.md'} | {n for (b, n) in expected if b == bits})
            self.assertIn(f'tests/fixtures/aes{bits}/*', manifest['package']['include'])
            self.assertIn(relative, self.registry['groups']['aes-build']['paths'])
        for (bits, name), digest in expected.items():
            path = ROOT / f'crates/brynja-crypto/tests/fixtures/aes{bits}' / name
            self.assertFalse(path.is_symlink())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_aes_mutation_and_codegen_scope(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'aes'}
        mutation = checks['mutation-controls']
        self.assertEqual(mutation['command'], ['python3', 'scripts/aes/check-aes-mutations.py'])
        self.assertEqual(mutation['success']['unique_lines'], [aes_runner_tests.mutation.MARKER] +
                         ['AES_MUTATION_REJECTED: ' + m[0] for m in aes_runner_tests.mutation.MUTATIONS] +
                         [aes_runner_tests.mutation.SCRATCH_MARKER])
        self.assertTrue({'aes-mutations', 'compiler', 'hash-core'} <= set(mutation['inputs']))
        self.assertIn('assurance/aes-avs/fixtures', self.registry['groups']['aes-mutations']['paths'])
        owner = checks['owner-dispatch']
        self.assertEqual(owner['command'], ['python3', 'scripts/aes/check-aes-owner-cleanup.py'])
        self.assertEqual(owner['platform'], 'linux-x86_64')
        self.assertTrue({'aes-owner-codegen', 'compiler', 'hkdf-msrv'} <= set(owner['inputs']))
        self.assertEqual(owner['success']['unique_lines'], [aes_runner_tests.owner.MARKER] +
                         [f'AES owner dispatch: PASS; Rust {compiler}; x86_64; panic={panic}; 7 probes; 12 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        paths = self.registry['groups']['aes-owner-codegen']['paths']
        for helper in ('scripts/hkdf/hkdf_owner_codegen.py', 'scripts/hmac/hmac_engine_codegen.py',
                       'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(helper, paths)

    def test_aes_dataflow_review_scope(self):
        check = next(c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'dataflow-review')
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-dataflow.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertTrue({'aes-build', 'aes-dataflow', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [aes_dataflow_tests.flow.MARKER] +
                         [f'AES dataflow: PASS; Rust {compiler}; panic={panic}; 11 helpers; {count} inverse machine instructions'
                          for compiler, count in (('1.90.0', 740), ('1.99.1', 749)) for panic in ('abort', 'unwind')] +
                         [f'AES machine review: PASS; Rust {compiler}; panic={panic}; 11 reviewed instruction streams'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        self.assertEqual(set(self.registry['groups']['aes-dataflow']['paths']), {
            'scripts/aes/check-aes-dataflow.py', 'scripts/aes/test-aes-dataflow.py',
            'scripts/aes/aes_machine_review.py', 'scripts/aes/machine-review.json',
            'docs/assurance/aes128-development.md', 'docs/assurance/aes-wide-development.md',
            'scripts/hmac/hmac_engine_codegen.py', 'scripts/hmac/hmac_verifiers.py',
            'scripts/repository/facade_cargo_environment.py'})
        self.assertIn('PYTHONOPTIMIZE', check['reject_environment'])

    def test_aes_operation_cleanup_scope(self):
        checks = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'operation-cleanup']
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-operation-cleanup.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertTrue({'aes-operation-codegen', 'aes-build', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [aes_runner_tests.operation.MARKER] +
                         [f'AES operation cleanup: PASS; Rust {compiler}; x86_64; panic={panic}; 7 scratch bodies; 3 explicit clears; 75 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        paths = self.registry['groups']['aes-operation-codegen']['paths']
        for helper in ('scripts/aes/check-aes-operation-cleanup.py', 'scripts/aes/test-aes-runners.py',
                       'scripts/hmac/hmac_engine_codegen.py', 'scripts/hmac/hmac_engine_scratch.py',
                       'scripts/hmac/hmac_verifiers.py', 'scripts/repository/facade_cargo_environment.py'):
            self.assertIn(helper, paths)

    def test_aes_wide_operation_cleanup_scope(self):
        checks = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'wide-operation-cleanup']
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-wide-operation-cleanup.py'])
        self.assertEqual(check['platform'], 'linux-x86_64')
        self.assertEqual(check['category'], 'compiler')
        self.assertTrue({'aes-wide-operation-codegen', 'aes-build', 'compiler', 'hkdf-msrv', 'hash-core'} <= set(check['inputs']))
        self.assertEqual(check['success']['unique_lines'], [wide_operation_tests.wide.MARKER] +
                         [f'AES wide operation cleanup: PASS; Rust {compiler}; x86_64; panic={panic}; 14 scratch bodies; 4 explicit clears; 130 rejected IR mutations'
                          for compiler in ('1.90.0', '1.99.1') for panic in ('abort', 'unwind')])
        self.assertEqual(set(self.registry['groups']['aes-wide-operation-codegen']['paths']), {
            'scripts/aes/check-aes-wide-operation-cleanup.py', 'scripts/aes/test-aes-wide-operation-cleanup.py',
            'scripts/aes/check-aes-operation-cleanup.py', 'scripts/hmac/hmac_engine_codegen.py',
            'scripts/hmac/hmac_engine_scratch.py', 'scripts/hmac/hmac_verifiers.py',
            'scripts/repository/facade_cargo_environment.py'})

    def test_aes_development_owner_scope(self):
        selected = [c for c in self.registry['checks'] if c['component'] == 'aes' and c['id'] == 'owner-contract']
        self.assertEqual(len(selected), 1)
        check = selected[0]
        self.assertEqual(check['command'], ['python3', 'scripts/cryptography/test-aes-owner-contract.py'])
        self.assertEqual(check['success'], {'contains': ['Ran 24 tests in '], 'unique_lines': ['OK']})
        paths = self.registry['groups']['aes-owner-contract']['paths']
        for path in ('security/cryptographic-api-profile-policy.toml', 'verification/checks.toml',
                     'scripts/cryptography/aes_owner_contract.py', 'scripts/cryptography/rust_source_contract.py',
                     'scripts/cryptography/test-aes-owner-contract.py'):
            self.assertIn(path, paths)
