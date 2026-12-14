"""Candidate and publication plan coverage for scoped releases."""

import csv
import json
import re
import runpy
import shutil
import tomllib
from unittest.mock import patch

import x690_checkpoint as checkpoint
import registry_baseline

import release_crates as publisher
import scoped_release as scoped


class ReleasePlanCases:
    def test_version_matrix_matches_upload_order_and_retained_versions(self):
        release = tomllib.loads((scoped.ROOT / 'release-crates.toml').read_text())
        matrix = (scoped.ROOT / 'docs/CRATE_VERSION_MATRIX.md').read_text()
        selected, rest = matrix.split('## Retained versions', 1)
        retained, rest = rest.split('## Not for publication', 1)
        private = rest.split('\n\n')[1]
        rows = release['crates']
        self.assertEqual(re.findall(r'^\| `([\w-]+)` \| (\S+) \| (\S+) \|', selected, re.M),
                         [(n, release['release']['baseline'] if n == 'brynja' else
                           'New' if rows[n]['change'] == 'initial' else rows[n]['previous_version'],
                           rows[n]['version']) for n in publisher.publish_plan(release)])
        self.assertCountEqual(re.findall(r'^\| `([\w-]+)` \| (\S+) \|', retained, re.M),
                              [(n, r['version']) for n, r in rows.items() if r['change'] == 'unchanged'])
        self.assertCountEqual(re.findall(r'`([\w-]+)`', private),
                              [n for n, r in rows.items() if r['change'] in ('unpublished', 'repository')])

    def test_published_baseline_requires_unique_matching_non_yanked_entries(self):
        row = dict(name='example', vers='1.0.0', cksum='a' * 64, yanked=False)
        def verify(data):
            return registry_baseline.archived_index(data, row['name'], row['vers'], row['cksum'])

        def encode(**values):
            return b'1.0.0\0' + json.dumps({**row, **values}).encode() + b'\0'

        self.assertEqual(json.loads(verify(encode())), row)
        for data in (b'', encode() * 2, encode(name='another'), encode(vers='1.0.1'),
                     encode(cksum='b' * 64), encode(yanked=True)):
            with self.assertRaises(ValueError):
                verify(data)

    def test_hkdf_checkpoint_covers_both_routes_on_each_platform(self):
        targets = ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-musl', 'aarch64-apple-darwin',
                   'riscv64gc-unknown-linux-gnu', 'x86_64-pc-windows-msvc')
        with (scoped.ROOT / 'assurance/hkdf-public-api/v0.35.3-platforms.tsv').open() as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        self.assertCountEqual([(r['target'], r['rust'], r['import']) for r in rows],
                              [(t, v, p) for t in targets for v in ('1.90.0', '1.100.1')
                               for p in ('direct', 'facade')])
        for row in rows:
            self.assertEqual((row['tests'], row['result']), ('5', 'PASS'))
            self.assertRegex(row['executable_sha256'], r'^[0-9a-f]{64}$')

    def test_schema_consumer_requires_all_and_only_the_packaged_cases(self):
        hosted = runpy.run_path(str(scoped.ROOT / 'scripts/pki/schema_hosted.py'))
        names = sorted(hosted['CASES'])
        self.assertEqual(len(names), 14)
        lines = [f'test {name} ... ok' for name in names]
        summary = 'test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'
        report = '\n'.join([*lines, summary])
        hosted['verify'](report)
        for text in (report.replace(lines[0], ''), report.replace(lines[1], lines[0]),
                     report.replace(names[-1], names[-1] + '_extra'), report + '\n' + lines[0],
                     report.replace('14 passed', '13 passed'), report.replace('0 ignored', '1 ignored'),
                     report.replace('0 filtered', '1 filtered'), report + '\n' + summary):
            with self.assertRaises(ValueError):
                hosted['verify'](text)

    def test_schema_consumer_rejects_graph_or_test_origin_drift(self):
        hosted = runpy.run_path(str(scoped.ROOT / 'scripts/pki/schema_hosted.py'))
        root = scoped.ROOT
        package = hosted['PACKAGE']
        leaf = dict(name=package, source=None, manifest_path=root / 'schema/Cargo.toml',
                    dependencies=[], publish=[], features={'default': []})
        dep = dict(name=package, optional=False, uses_default_features=False, features=[], kind=None, target=None)
        test = dict(name='model', kind=['test'], src_path=root / 'schema/tests/model.rs')
        consumer = dict(name='schema-consumer', source=None, manifest_path=root / 'consumer/Cargo.toml',
                        dependencies=[dep], targets=[test], publish=[])
        hosted['graph'](root, {'packages': [leaf, consumer]})
        for row, change in (
                (leaf, {'publish': None}), (leaf, {'source': 'registry'}),
                (leaf, {'manifest_path': root / 'crates' / package / 'Cargo.toml'}),
                (leaf, {'dependencies': [dep]}), (leaf, {'features': {'default': [], 'std': []}}),
                (dep, {'uses_default_features': True}), (dep, {'optional': True}),
                (test, {'src_path': root / 'consumer/tests/model.rs'})):
            with patch.dict(row, change), self.assertRaises(ValueError):
                hosted['graph'](root, {'packages': [leaf, consumer]})
        with self.assertRaises(ValueError):
            hosted['graph'](root, {'packages': [leaf, consumer, consumer]})

    def test_schema_hosted_public_consumer_matrix(self):
        targets = ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-musl', 'aarch64-apple-darwin',
                   'riscv64gc-unknown-linux-gnu', 'x86_64-pc-windows-msvc')
        with (scoped.ROOT / 'assurance/asn1-schema/v0.36.0-platforms.tsv').open() as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        self.assertEqual([(r['target'], r['rust']) for r in rows],
                         [(t, v) for t in targets for v in ('1.90.0', '1.100.1')])
        for row in rows:
            mode = 'host-cpu-kvm' if row['target'].endswith('msvc') else 'native'
            self.assertEqual((row['execution'], row['route'], row['tests'], row['result']),
                             (mode, 'direct', '14', 'PASS'))
            self.assertRegex(row['executable_sha256'], r'^[0-9a-f]{64}$')

    def test_standalone_schema_milestone_has_no_publication_or_checkpoint_reuse(self):
        plan = scoped.load('0.36.0')
        commands = {check['id']: check['command'] for check in plan['checks']}
        self.assertEqual(len(commands), 66)
        self.assertIn('standalone ASN.1 type model', plan['scope'])
        self.assertIn('asn1-schema', plan['ci_checks'])
        self.assertEqual(commands['asn1-schema'], ['python3', 'scripts/pki/check-asn1-schema.py'])
        self.assertNotIn('registry-consumer', commands)
        self.assertIn('HKDF-SHA3', plan['scope'])
        self.assertIn('crate-readmes', plan['ci_checks'])
        self.assertIn('crate-readme-controls', plan['ci_checks'])
        self.assertIn('assurance/crate-readmes/Cargo.toml', commands['crate-readme-examples'])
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
        self.assertNotIn('ber-bounded-evidence', commands)
        self.assertNotIn('ber-bounded-evidence', plan['ci_checks'])
        for codec in ('der', 'ber', 'cer'):
            self.assertNotIn(f'{codec}-acceptance-evidence', commands)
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
                         {'crate-readme-examples', 'chacha20poly1305-packaged-endpoints', 'aes-leaf-identity',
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
        self.assertEqual(release['release']['version'], '0.36.0')
        self.assertEqual(release['release']['baseline'], '0.35.3')
        self.assertEqual(release['crates']['brynja']['previous_version'], '0.35.3')
        self.assertEqual(release['crates']['brynja']['change'], 'metadata')
        self.assertEqual(release['crates']['brynja-pki']['change'], 'metadata')
        self.assertEqual(release['release']['cumulative_milestones'], ['0.36.0'])
        leaf = 'brynja-encoding-asn1-schema'
        self.assertIn(leaf, packages)
        self.assertIn(leaf, commands['crypto-format'])
        self.assertEqual(release['crates'][leaf]['change'], 'unpublished')
        for name in ('brynja-encoding-ber', 'brynja-encoding-cer', 'brynja-encoding-der'):
            self.assertLess(publisher.PUBLISH_ORDER.index('brynja-encoding-asn1'), publisher.PUBLISH_ORDER.index(name))
            self.assertLess(publisher.PUBLISH_ORDER.index(name), publisher.PUBLISH_ORDER.index('brynja'))
        for name in ('brynja-encoding-asn1', 'brynja-encoding-ber', 'brynja-encoding-cer', 'brynja-encoding-der'):
            self.assertIn(name, packages)
            self.assertIn(name, commands['crypto-format'])
            self.assertEqual(release['crates'][name]['previous_version'], '0.1.0')
            self.assertEqual(release['crates'][name]['change'], 'unchanged')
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
        self.assertFalse(release['release']['exceptional'])
        self.assertEqual(release['release']['exception_reason'], '')
        self.assertLess(publisher.PUBLISH_ORDER.index('brynja-encoding-der'),
                        publisher.PUBLISH_ORDER.index('brynja-pki'))
        self.assertEqual(release['crates']['brynja-crypto-cpu']['change'], 'unchanged')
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
        selected = publisher.publish_plan(release)
        self.assertFalse(selected)
        self.assertFalse(any(row['publish'] for row in release['crates'].values()))
        for name, row in release['crates'].items():
            if name != 'brynja' and row['previous_version'] != 'unpublished':
                self.assertEqual(row['version'], row['previous_version'])
        for name in ('brynja-crypto', 'brynja-crypto-cpu', 'brynja-pki'):
            self.assertEqual(release['crates'][name]['version'], '0.4.0')
        order = publisher.PUBLISH_ORDER
        self.assertLess(order.index('brynja-legacy-hmac'), order.index('brynja-legacy-hkdf'))

    def test_codec_reuse_is_only_for_this_public_checkpoint(self):
        for version, stage in (('0.35.2', 'public'), ('0.35.3', 'internal'), ('0.35.3-rc.1', 'public'),
                               ('0.35.4', 'public'), ('0.36.0', 'public')):
            with self.subTest(version=version, stage=stage), self.assertRaisesRegex(ValueError, 'only authorized'):
                checkpoint.compare_inputs(self.root, self.root,
                    {'release': dict(version=version, milestone='0.35.3', stage=stage)})
        with patch.object(checkpoint, 'git', return_value='wrong tag'), self.assertRaisesRegex(ValueError, 'tag'):
            checkpoint.signed_snapshot(self.root, self.root / 'tag')
        with patch.object(checkpoint, 'git', side_effect=[
                checkpoint.OBJECT + '\n' + checkpoint.COMMIT, ValueError('bad signature')]) as verify:
            with self.assertRaisesRegex(ValueError, 'bad signature'):
                checkpoint.signed_snapshot(self.root, self.root / 'tag')
            verify.assert_called_with(self.root, 'verify-tag', checkpoint.OBJECT)

    def test_codec_reuse_rejects_build_source_and_dependency_drift(self):
        for folder in checkpoint.TREES:
            (self.root / folder).mkdir(parents=True)
        for file in checkpoint.FILES:
            self.write(file, 'frozen')
        self.write('Cargo.toml', '[workspace.dependencies]\nbrynja-crypto = { path = "crates/brynja-crypto", version = "=0.3.0" }\n')
        self.write('Cargo.lock', '[[package]]\nname = "brynja-crypto"\nversion = "0.3.0"\n')
        self.write('crates/brynja-core/src/lib.rs', 'core')
        self.write('assurance/der-fuzz/Cargo.lock', 'pinned')
        base = self.root / 'original'
        for file in (*checkpoint.FILES, 'Cargo.toml', 'Cargo.lock'):
            (base / file).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(self.root / file, base / file)
        for folder in checkpoint.TREES:
            shutil.copytree(self.root / folder, base / folder)
        plan = dict(release=dict(version='0.35.3', milestone='0.35.3', stage='public'),
                    crates={'brynja-crypto': dict(publish=True, version='0.4.0')})
        for path in ('Cargo.toml', 'Cargo.lock'):
            self.write(path, (base / path).read_text().replace('0.3.0', '0.4.0'))
        self.write('crates/brynja-encoding-ber/README.md', 'documentation only')
        checkpoint.compare_inputs(self.root, base, plan)
        for path in ('Cargo.toml', 'Cargo.lock', '.cargo/config.toml', 'rust-toolchain.toml',
                     'crates/brynja-core/src/lib.rs', 'crates/brynja-encoding-der/build.rs',
                     'crates/brynja-encoding-cer/Cargo.toml', 'crates/brynja-encoding-ber/src/new.rs',
                     'crates/brynja-encoding-asn1/src/lib.rs', 'assurance/der-fuzz/Cargo.lock',
                     'assurance/der-fuzz/seeds/input.hex', *checkpoint.FILES[:2]):
            with self.subTest(path=path):
                target = self.root / path
                original = target.read_bytes() if target.exists() else None
                self.write(path, 'changed')
                with self.assertRaisesRegex(ValueError, 'input changed|workspace change'):
                    checkpoint.compare_inputs(self.root, base, plan)
                if original is not None:
                    target.write_bytes(original)
                else:
                    target.unlink()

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
