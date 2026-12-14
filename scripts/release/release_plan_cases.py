"""Candidate and publication plan coverage for scoped releases."""

import tomllib

import release_crates as publisher
import scoped_release as scoped


class ReleasePlanCases:
    def test_joint_x690_internal_milestone_is_scoped_and_does_not_publish(self):
        plan = scoped.load('0.35.2')
        commands = {check['id']: check['command'] for check in plan['checks']}
        self.assertEqual(len(commands), 66)
        self.assertIn('standalone canonical CER reader', plan['scope'])
        self.assertIn('canonical CER writing', plan['scope'])
        self.assertIn('cer-writer', plan['ci_checks'])
        self.assertEqual(commands['cer-writer'],
                         ['cargo', 'test', '--locked', '-p', 'brynja-encoding-cer', '--all-features'])
        for check, script in (('cer-reader-contract', 'test-cer-reader.py'),
                              ('cer-reader-archive', 'check-cer-consumer.py')):
            self.assertIn(check, plan['ci_checks'])
            self.assertEqual(commands[check], ['python3', 'scripts/pki/' + script])
        self.assertEqual(commands['ber-acceptance'],
                         ['python3', 'scripts/pki/check-ber-consumer.py', '--ber-interop'])
        self.assertIn('ber-acceptance', plan['ci_checks'])
        self.assertIn('standalone BER acceptance', plan['scope'])
        self.assertEqual(commands['workspace-source-size'], ['python3', 'scripts/repository/check-source-size.py'])
        self.assertIn('workspace-source-size', plan['ci_checks'])
        self.assertEqual(commands['ber-framing-contract'], ['python3', 'scripts/pki/test-ber-framing.py'])
        self.assertIn('ber-framing-contract', plan['ci_checks'])
        self.assertIn("codec-fuzz-controls", plan["ci_checks"])
        self.assertNotIn('deferred_codec_evidence', plan)
        self.assertEqual(commands['x690-acceptance'], ['python3', 'scripts/pki/check-x690-consumer.py'])
        self.assertIn('x690-acceptance', plan['ci_checks'])
        self.assertIn('joint X.690 interoperability', plan['scope'])
        self.assertIn('ber-bounded-evidence', commands)
        self.assertNotIn('ber-bounded-evidence', plan['ci_checks'])
        for codec in ('der', 'ber', 'cer'):
            self.assertIn(f'{codec}-acceptance-evidence', commands)
            self.assertNotIn(f'{codec}-acceptance-evidence', plan['ci_checks'])
        self.assertIn('bounded typed BER encoding', plan['scope'])
        self.assertIn('typed and schema-aware BER decoding', plan['scope'])
        self.assertEqual(commands['der-ownership'],
                         ['python3', 'scripts/pki/check-der-consumer.py', '--require-complete', '--ber-interop'])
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
        self.assertEqual(lint[lint.index('--features') + 1], 'brynja-encoding-cer/secret-output,brynja-encoding-der/secret-output,brynja-math-fixed/secret-exponent,' + commands['crypto-tests'][-1]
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
                         {'der-acceptance-evidence', 'ber-acceptance-evidence', 'cer-acceptance-evidence',
                          'ber-bounded-evidence', 'chacha20poly1305-packaged-endpoints', 'aes-leaf-identity',
                          'sbom', 'dependency-policy', 'advisories', 'gmac-public-consumer',
                          'aead-packaged-endpoints', 'ghash-package-controls', 'ghash-packaged-endpoints',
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
        self.assertEqual(release['release']['version'], '0.35.2')
        self.assertEqual(release['release']['baseline'], '0.30.6')
        self.assertEqual(release['crates']['brynja']['previous_version'], '0.35.1')
        self.assertEqual(release['crates']['brynja']['change'], 'code')
        self.assertEqual(release['release']['cumulative_milestones'], ['0.31.0', '0.31.1', '0.31.2', '0.31.3', '0.32.0', '0.32.1', '0.32.2', '0.33.0', '0.33.1', '0.33.2', '0.34.0', '0.34.1', '0.34.2', '0.34.3', '0.34.4', '0.34.5', '0.34.6', '0.34.7', '0.34.8', '0.34.9', '0.34.10', '0.35.0', '0.35.1', '0.35.2'])
        for name in ('brynja-encoding-ber', 'brynja-encoding-cer', 'brynja-encoding-der'):
            self.assertLess(publisher.PUBLISH_ORDER.index('brynja-encoding-asn1'), publisher.PUBLISH_ORDER.index(name))
            self.assertLess(publisher.PUBLISH_ORDER.index(name), publisher.PUBLISH_ORDER.index('brynja'))
        for name in ('brynja-encoding-asn1', 'brynja-encoding-ber', 'brynja-encoding-cer', 'brynja-encoding-der'):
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
        self.assertIn('opt-in CER facade and joint X.690 acceptance',
                      release['release']['exception_reason'])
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
