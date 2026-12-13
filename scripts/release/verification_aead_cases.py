"""AEAD registry, packaging and execution bindings."""

import json
import runpy
import tomllib

from verification_runner_inventory import ROOT


class AeadRegistryCases:
    def test_x86_gcm_pair_binds_baseline_probe_and_both_toolchains(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'x86-pair-development'))
        groups = [self.registry['groups'][key] for key in check['inputs']]
        paths = {path for group in groups for path in group.get('paths', [])}
        self.assertTrue({check['command'][1], 'assurance/aes-kernel-candidate/probe.rs',
                         'scripts/aes/check-aes-static.py', 'crates/brynja-crypto/src',
                         'crates/brynja-crypto/tests/aead_pair.rs',
                         'crates/brynja-crypto/tests/native/vectors.rs',
                         'crates/brynja-crypto-cpu/src', 'Cargo.lock'} <= paths)
        tools = {(t['program'], t.get('toolchain')) for group in groups for t in group.get('tools', [])}
        for version in ('1.90.0', '1.100.0'):
            self.assertTrue({('rustc', version), ('cargo', version)} <= tools)
            self.assertIn(f'{version}: required AES-NI and PCLMUL composition passed',
                          check['success']['unique_lines'])
            self.assertIn(f'{version}: staged native error and unwind sweeps passed',
                          check['success']['unique_lines'])
        self.assertIn(('python3', None), tools)
        self.assertEqual(check['platform'], 'linux-x86_64')

    def test_installed_aead_consumers_bind_route_specific_evidence(self):
        for native in (False, True):
            ident = 'installed-x86-consumer' if native else 'installed-portable-consumer'
            check, = (c for c in self.registry['checks'] if (c['component'], c['id']) == ('aes_gcm', ident))
            self.assertEqual(check['command'], ['python3', 'scripts/aes-gcm/check-installed-consumer.py']
                             + (['--native-x86'] if native else []))
            groups = [self.registry['groups'][key] for key in check['inputs']]
            paths = {path for group in groups for path in group.get('paths', [])}
            self.assertTrue({check['command'][1], 'assurance/aead-installed-consumer/main.rs',
                             'assurance/aes-gcm-consumer/tests', 'crates/brynja-crypto-cpu',
                             'scripts/aes-gcm/check-packaged-api.py', 'assurance/aes-kernel-candidate/probe.rs'} <= paths)
            features = ('aes-gcm-execution', 'gmac-execution') if native else ('aes-gcm', 'gmac')
            marker = 'AEAD_INSTALLED_NATIVE_PASS' if native else 'AEAD_INSTALLED_PORTABLE_PASS'
            self.assertEqual(set(check['success']['unique_lines']), {marker} | {
                f'{version} {route} {feature}: installed consumer passed'
                for version in ('1.90.0', '1.100.0') for route in ('standalone', 'direct', 'facade') for feature in features})
            if native:
                self.assertEqual(check['platform'], 'linux-x86_64')
                self.assertIn('scripts/aes-gcm/paired_linked.py', paths)
                self.assertTrue(any(t['program'] == 'llvm-objdump' for group in groups for t in group.get('tools', [])))

    def test_gcm_transaction_proofs_track_the_production_boundary(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'transaction-proof'))
        self.assertEqual(check['inputs'], ['kani-tools', 'kani-setup', 'aes-gcm-transaction'])
        paths = set(self.registry['groups']['aes-gcm-transaction']['paths'])
        production = 'crates/brynja-aead-gcm/src/aes_gcm/portable/transaction.rs'
        fixture = 'assurance/aes-gcm-transaction'
        self.assertTrue({production, production.replace('/transaction.rs', '.rs'),
                         fixture + '/src', fixture + '/Cargo.toml', fixture + '/Cargo.lock',
                         check['command'][1]} <= paths)
        self.assertIn(f'#[path = "../../../{production}"]', (ROOT / fixture / 'src/lib.rs').read_text())
        self.assertEqual(check['success']['unique_lines'], ['separate_commit: verified',
                         'in_place_commit: verified', 'AES_GCM_TRANSACTION_PROOFS_COMPLETE'])

    def test_gmac_selection_does_not_treat_failed_decrypt_with_text_as_gmac(self):
        select = runpy.run_path(str(ROOT / 'scripts/gmac/check-consumer.py'))['select_gmac']
        records = ['seal\tk\ti\t\t\t\tt', 'reject\tk\ti\ta\t01\t\tt',
                   'open\tk\ti\ta\t01\t02\tt', 'reject\tk\ti\ta\t\t\tt']
        self.assertEqual(list(select(records)), ['seal\tk\ti\t\tt', 'reject\tk\ti\ta\tt'])

    def test_gmac_replay_binds_only_gmac_routes_and_all_observed_outputs(self):
        groups = self.registry['groups']
        fixture = 'assurance/gmac-consumer'
        paths = set(groups['gmac-consumer']['paths'])
        lock = tomllib.loads((ROOT / fixture / 'Cargo.lock').read_text())
        self.assertTrue({f"crates/{p['name']}" for p in lock['package']
                         if p['name'] != 'gmac-consumer'} <= paths)
        self.assertTrue({fixture + '/' + file for file in ('src', 'Cargo.toml', 'Cargo.lock')} <= paths)
        manifest = tomllib.loads((ROOT / fixture / 'Cargo.toml').read_text())
        for route, dep in [('direct', 'brynja-crypto'), ('facade', 'brynja')]:
            self.assertEqual(manifest['features'][route], ['dep:' + dep])
            self.assertEqual(manifest['dependencies'][dep]['features'], ['gmac'])
            self.assertIs(manifest['dependencies'][dep]['default-features'], False)
        self.assertEqual(set(groups['gmac-gcmvs']['paths']),
                         {'scripts/aes-gcm/check-gcmvs.py', fixture + '/examples/nist.rs'})
        self.assertEqual(groups['gmac-gcmvs']['optional_paths'], ['references/local/gcmtestvectors.zip'])
        for cid, mode, summary in [('public-consumer', 'public', 'public GMAC, feature isolation, typed tag, Cortex-M compile'),
                                   ('nist-aad-only', 'nist', 'generate=3375 verify=1657 reject=1718')]:
            check, = (c for c in self.registry['checks'] if (c['component'], c['id']) == ('gmac', cid))
            self.assertEqual(check['command'], ['python3', 'scripts/gmac/check-consumer.py', mode])
            self.assertIn(check['command'][1], paths)
            self.assertEqual(check['inputs'], ['gmac-consumer', 'hkdf-msrv'] + (['gmac-gcmvs'] if mode == 'nist' else []))
            self.assertEqual(check['success']['unique_lines'],
                             [f'{v} {r}: {summary}' for v in ('1.90.0', '1.100.0') for r in ('direct', 'facade')]
                             + [f'GMAC_{mode.upper()}_COMPLETE'])

    def test_gcm_public_consumer_tracks_both_routes_and_their_sources(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'public-consumer'))
        self.assertEqual(check['command'], ['python3', 'scripts/aes-gcm/check-public-consumer.py'])
        self.assertIn('hkdf-msrv', check['inputs'])
        group = self.registry['groups']['aes-gcm-consumer']
        consumer = 'assurance/aes-gcm-consumer'
        lock = tomllib.loads((ROOT / consumer / 'Cargo.lock').read_text())
        required = {f"crates/{p['name']}" for p in lock['package'] if p['name'] != 'aes-gcm-consumer'}
        self.assertTrue(required | {check['command'][1], consumer + '/src', consumer + '/Cargo.toml',
                                    consumer + '/Cargo.lock'} <= set(group['paths']))
        self.assertEqual(check['success']['contains'], ['AES_GCM_PUBLIC_CONSUMER_COMPLETE'])

    def test_gmac_differential_has_independent_oracle_and_exact_route_counts(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('gmac', 'boundary-differential'))
        self.assertEqual(check['inputs'], ['gmac-consumer', 'hkdf-msrv', 'gmac-boundaries'])
        group = self.registry['groups']['gmac-boundaries']
        self.assertEqual(group['tools'], [{'program': 'go'}])
        self.assertEqual(set(group['paths']), {check['command'][1], 'assurance/gmac-oracle/boundaries.go',
                                               'assurance/gmac-consumer/examples/nist.rs'})
        self.assertEqual(check['success']['unique_lines'], [
            f'{v} {r}: generate=2730 verify=2730 reject=2730'
            for v in ('1.90.0', '1.100.0') for r in ('direct', 'facade')] + ['GMAC_BOUNDARY_COMPLETE'])

    def test_gcm_differential_binds_oracle_replay_and_both_compilers(self):
        check, = (c for c in self.registry['checks'] if
                  (c['component'], c['id']) == ('aes_gcm', 'boundary-differential'))
        self.assertEqual(check['inputs'], ['aes-gcm-boundaries', 'aes-gcm-consumer', 'hkdf-msrv'])
        group = self.registry['groups']['aes-gcm-boundaries']
        self.assertEqual(group['tools'], [{'program': 'go'}])
        self.assertTrue({check['command'][1], 'assurance/aes-gcm-oracle/boundaries.go',
                         'assurance/aes-gcm-consumer/examples/gcmvs.rs',
                         'scripts/repository/facade_cargo_environment.py'} <= set(group['paths']))
        self.assertEqual(check['success']['unique_lines'], [
            f'{v}: seal=22050 open=22050 reject=22050; 11025 messages, both layouts'
            for v in ('1.90.0', '1.100.0')] + ['AES_GCM_BOUNDARY_DIFFERENTIAL_COMPLETE'])

    def test_ghash_field_and_lifecycle_contracts(self):
        checks = {c['id']: c for c in self.registry['checks'] if c['component'] == 'ghash'}
        groups = dict(self.registry['groups'])
        for include in self.registry['includes']:
            groups.update(json.loads((ROOT / include).read_text())['groups'])
        self.assertEqual(set(checks), {'portable-field', 'miri-lifecycle', 'asan-lifecycle', 'mid-update-retirement',
                                      'x86-update-codegen', 'cross-update-codegen', 'raw-feature-gate',
                                      'first-host-observation-replay', 'packaged-public-api', 'packaged-candidates',
                                      'packaged-x86-runtime', 'packaged-rv64-runtime', 'packaged-pmull-runtime',
                                      'amd-throughput-observation-replay', 'aws-throughput-observation-replay',
                                      'apple-throughput-observation-replay', 'rv64-throughput-observation-replay',
                                      'intel-throughput-observation-replay',
                                      'pclmul-timing-observation-replay',
                                      'pmull-timing-observation-replay',
                                      'rv64-timing-observation-replay',
                                      'rv64-branch-observation-replay',
                                      'rv64-cache-observation-replay',
                                      'apple-counter-sample-replay',
                                      'amd-counter-observation-replay',
                                      'aws-counter-observation-replay',
                                      'linked-timing-code-replay',
                                      'rv64-vector-capability-qemu',
                                      'pclmul-candidate-msrv', 'pclmul-candidate-latest',
                                      'pclmul-unavailable-qemu', 'pclmul-incremental-msrv',
                                      'pclmul-incremental-latest', 'pclmul-incremental-qemu',
                                      'pmull-field-qemu-msrv', 'pmull-field-qemu-latest',
                                      'rv64-field-qemu-msrv', 'rv64-field-qemu-latest',
                                      'rv64-incremental-qemu-msrv', 'rv64-incremental-qemu-latest',
                                      'pmull-incremental-qemu-msrv', 'pmull-incremental-qemu-latest',
                                      'pmull-incremental-qemu-denied',
                                      'pclmul-scalar-aes-msrv', 'pclmul-scalar-aes-latest', 'pclmul-scalar-aes-qemu'})
        throughput = checks['amd-throughput-observation-replay']
        retirement = checks['mid-update-retirement']
        self.assertEqual(retirement['success']['exact_tests'], 1)
        self.assertEqual(retirement['command'][-2], '--exact')
        self.assertIn('test ' + retirement['command'][-1] + ' ... ok', retirement['success']['contains'])
        self.assertEqual(throughput['category'], 'record')
        self.assertEqual(throughput['command'], ['python3', 'scripts/ghash/test-throughput.py'])
        self.assertEqual(throughput['inputs'], ['ghash-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-amd-9950x3d',
                      groups['ghash-throughput-replay']['paths'])
        arm = checks['aws-throughput-observation-replay']
        self.assertEqual(arm['category'], 'record')
        self.assertEqual(arm['command'], ['python3', 'scripts/ghash/test-arm-throughput.py'])
        self.assertEqual(arm['inputs'], ['ghash-arm-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-aws-neoverse-v2',
                      groups['ghash-arm-throughput-replay']['paths'])
        apple = checks['apple-throughput-observation-replay']
        self.assertEqual(apple['category'], 'record')
        self.assertEqual(apple['command'], ['python3', 'scripts/ghash/test-apple-throughput.py'])
        self.assertEqual(apple['inputs'], ['ghash-apple-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-apple-m2-pro',
                      groups['ghash-apple-throughput-replay']['paths'])
        rv = checks['rv64-throughput-observation-replay']
        self.assertEqual(rv['category'], 'record')
        self.assertEqual(rv['command'], ['python3', 'scripts/ghash/test-rv64-throughput.py'])
        self.assertEqual(rv['inputs'], ['ghash-rv64-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-spacemit-x60',
                      groups['ghash-rv64-throughput-replay']['paths'])
        intel = checks['intel-throughput-observation-replay']
        self.assertEqual(intel['category'], 'record')
        self.assertEqual(intel['command'], ['python3', 'scripts/ghash/test-intel-throughput.py'])
        self.assertEqual(intel['inputs'], ['ghash-intel-throughput-replay'])
        self.assertIn('assurance/ghash-observations/throughput-intel-6975p-c',
                      groups['ghash-intel-throughput-replay']['paths'])
        for endpoint in ('msrv', 'latest', 'qemu'):
            row = checks['pclmul-scalar-aes-' + endpoint]
            self.assertEqual(row['command'][row['command'].index('--features') + 1],
                             'hazmat-ghash,cpu,hazmat-aes-block')
            self.assertIn('--no-default-features', row['command'])
            self.assertEqual(row['command'][-3:], ['--test', 'ghash_field', 'scalar_aes::'])
            markers = {f'test scalar_aes::aes{width} ... ok' for width in (128, 192, 256)}
            if endpoint == 'qemu':
                markers.add('test scalar_aes::emulated_cpu_has_pclmul_but_no_aes ... ok')
                self.assertEqual(row['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'],
                                 'qemu-x86_64 -cpu max,+pclmulqdq,-aes,-vaes')
            self.assertEqual(set(row['success']['contains']), markers)
            self.assertEqual(row['success']['exact_tests'], len(markers))
            self.assertIn('ghash-scalar-pair', row['inputs'])
        for endpoint in ('msrv', 'latest', 'qemu'):
            row = checks['pclmul-incremental-' + endpoint]
            self.assertEqual(row['environment']['BRYNJA_GHASH_EVIDENCE'], '1')
            self.assertIn('--cfg brynja_ghash_pclmul_evidence', row['environment']['RUSTFLAGS'])
            self.assertIn('hazmat-ghash,cpu', row['command'])
            self.assertTrue({'ghash-owner-evidence', 'cpu-source', 'ghash-portable-field',
                             'ghash-lifecycle'} <= set(row['inputs']))
            self.assertEqual(row['success']['exact_tests'], 1 if endpoint == 'qemu' else 16)
            if endpoint == 'qemu':
                self.assertIn('-pclmulqdq', row['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'])
                self.assertIn('--exact', row['command'])
            else:
                self.assertIn('ghash_lifecycle', row['command'])
                self.assertIn('CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER', row['reject_environment'])
        qemu = checks['pclmul-unavailable-qemu']
        self.assertEqual(qemu['environment']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER'],
                         'qemu-x86_64 -cpu max,+aes,-pclmulqdq')
        self.assertEqual(qemu['success']['exact_tests'], 1)
        self.assertIn('--exact', qemu['command'])
        for endpoint, version in [('msrv', '1.90.0'), ('latest', '1.100.0')]:
            arm = checks[f'pmull-field-qemu-{endpoint}']
            rv = checks[f'rv64-field-qemu-{endpoint}']
            self.assertEqual(rv['command'], ['python3','scripts/ghash/check-rv64-field.py',version])
            self.assertEqual(rv['category'], 'emulated-control')
            self.assertEqual(rv['success']['exact_tests'], 13)
            self.assertEqual(rv['success']['unique_lines'],
                [f'GHASH_RV64_FIELD_PASS: {version}; emulated both, Zbkc alone, AES without CLMUL'])
            self.assertTrue({'ghash-rv64-qemu','cpu-source','ghash-candidate-build'} <= set(rv['inputs']))
            rv_owner = checks[f'rv64-incremental-qemu-{endpoint}']
            self.assertEqual(rv_owner['command'], [*rv['command'], '--incremental'])
            self.assertEqual(rv_owner['success']['exact_tests'], 41)
            self.assertEqual(rv_owner['success']['unique_lines'],
                [f'GHASH_RV64_INCREMENTAL_PASS: {version}; emulated both, Zbkc alone, AES without CLMUL'])
            self.assertTrue(set(rv['inputs']) | {'ghash-owner-evidence', 'ghash-scalar-pair',
                'ghash-lifecycle', 'ghash-portable-field'} <= set(rv_owner['inputs']))
            self.assertEqual(arm['command'], ['cargo', '+' + version, 'test', '--locked', '--offline',
                '--release', '--no-default-features', '-p', 'brynja-crypto-cpu', '--target',
                'aarch64-unknown-linux-musl', '--lib', 'ghash_pmull::', '--', '--include-ignored'])
            self.assertEqual(arm['category'], 'emulated-control')
            self.assertEqual(arm['environment']['CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER'],
                             'qemu-aarch64 -cpu max')
            self.assertTrue({'cpu-source', 'aes-kernel-qemu', 'ghash-candidate-build'} <= set(arm['inputs']))
            self.assertEqual(arm['success']['exact_tests'], 5)
            self.assertEqual(set(arm['success']['contains']), {f'test ghash_pmull::{name} ... ok' for name in
                ('every_basis_pair_and_dense_inputs', 'nist_framed_recurrence',
                 'admission::tests::missing_bundle_never_calls_the_kernel',
                 'admission::tests::wrong_kat_is_terminal_in_both_modes',
                 'admission::tests::unwind_latches_and_success_does_not_repeat_kat')})
            owner = checks['pmull-incremental-qemu-' + endpoint]
            self.assertEqual(owner['environment']['BRYNJA_GHASH_EVIDENCE'], '1')
            self.assertEqual(owner['command'][1], '+' + version)
            self.assertEqual(owner['environment']['RUSTFLAGS'], '--cfg brynja_ghash_pmull_evidence')
            self.assertIn('hazmat-ghash,cpu,hazmat-aes-block', owner['command'])
            self.assertEqual(owner['command'][-4:], ['--test','ghash_field','--test','ghash_lifecycle'])
            self.assertTrue({'ghash-owner-evidence','ghash-scalar-pair','cpu-source','aes-kernel-qemu'} <= set(owner['inputs']))
            self.assertEqual(owner['success']['exact_tests'], 19)
            self.assertTrue({f'test scalar_aes::aes{width} ... ok' for width in (128,192,256)} <= set(owner['success']['contains']))
            row = checks[f'pclmul-candidate-{endpoint}']
            self.assertEqual(row['platform'], 'linux-x86_64')
            self.assertEqual(row['command'], ['cargo', '+' + version, 'test', '--locked', '--offline',
                '--release', '--no-default-features', '-p', 'brynja-crypto-cpu', '--lib',
                'ghash_pclmul::', '--', '--include-ignored'])
            self.assertIn('cpu-source', row['inputs'])
            self.assertEqual(row['success']['exact_tests'], 5)
            self.assertEqual(len(set(row['success']['contains'])), 5)
        denied = checks['pmull-incremental-qemu-denied']
        self.assertIn('--cfg brynja_ghash_deny_pmull', denied['environment']['RUSTFLAGS'])
        self.assertEqual(denied['command'][-2:], ['--exact','pmull::masked_pmull_fails_closed_even_on_empty_finish'])
        self.assertEqual(denied['success']['exact_tests'], 1)
        packaged = checks['packaged-public-api']
        candidate = checks['packaged-candidates']
        self.assertEqual(candidate['platform'], 'linux-x86_64')
        self.assertTrue(set(packaged['inputs']) <= set(candidate['inputs']))
        self.assertIn(candidate['command'][1], groups['ghash-candidate-consumer']['paths'])
        self.assertEqual(candidate['success']['unique_lines'], ['GHASH_PACKAGED_CANDIDATES_COMPLETE'])
        self.assertEqual(packaged['command'], ['python3', 'scripts/ghash/check-packaged-api.py'])
        self.assertEqual(packaged['success'], {'contains': ['GHASH_PACKAGED_PORTABLE_COMPLETE']})
        inputs = {p for g in packaged['inputs'] for p in groups[g].get('paths', [])}
        self.assertTrue({'assurance/ghash-public-api', 'scripts/hkdf/check-hkdf-public-api.py',
                         'crates/brynja', 'crates/brynja-crypto', packaged['command'][1]} <= inputs)
        for name, count in [('portable-field', 10), ('miri-lifecycle', 4), ('asan-lifecycle', 4)]:
            row = checks[name]
            self.assertEqual(row['success'], {'minimum_tests': count, 'exact_tests': count,
                             'contains': [f'test result: ok. {count} passed; 0 failed; 0 ignored;']})
            paths = {p for group in row['inputs'] for p in groups[group].get('paths', [])}
            self.assertTrue({'Cargo.lock', 'Cargo.toml', 'crates/brynja-crypto/src',
                             'crates/brynja-crypto/Cargo.toml'} <= paths)
            if name == 'portable-field':
                self.assertIn('crates/brynja-crypto/tests/ghash_vectors', paths)
                self.assertEqual(row['command'][-2:], ['--test', 'ghash_field'])
                continue
            tool = name.split('-')[0]
            self.assertIn('crates/brynja-crypto/tests/ghash_lifecycle.rs', paths)
            self.assertIn(tool + '-tools', row['inputs'])
            self.assertEqual(row['platform'], 'linux-x86_64')
            self.assertEqual(row['command'], ['cargo', '+nightly-2026-09-11'] +
                             (['miri'] if tool == 'miri' else []) +
                             ['test', '--locked', '--offline', '--target', 'x86_64-unknown-linux-gnu',
                              '-p', 'brynja-crypto', '--no-default-features', '--features', 'hazmat-ghash', '--test', 'ghash_lifecycle'])
        asan = checks['asan-lifecycle']
        self.assertEqual(asan['environment']['RUSTFLAGS'], '-Zsanitizer=address')
        self.assertEqual(asan['environment']['ASAN_OPTIONS'], 'detect_leaks=1:halt_on_error=1:exitcode=1')
        self.assertEqual(asan['environment']['LSAN_OPTIONS'], 'exitcode=23')
        self.assertIn('CARGO_ENCODED_RUSTFLAGS', asan['reject_environment'])
