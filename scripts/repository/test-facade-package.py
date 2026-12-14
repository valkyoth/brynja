#!/usr/bin/env python3
"""Focused regressions for isolated facade acceptance (no compiler subprocess)."""
import copy
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import test_facade_keccak
import test_facade_sha2
import test_facade_keccak_routes
import test_facade_tuplehash
import test_facade_parallelhash
import test_facade_parallelhash_execution
import test_facade_sha3_execution
import test_facade_sha2_execution
import test_facade_kmac
import test_facade_hardened_sha3
import test_facade_scoped_sha2
import test_legacy_execution_package
import test_legacy_hardened_package
import test_legacy_strict_package
import test_legacy_resident_package
import test_strict_public_consumer
import test_strict_accelerated_consumer
import test_strict_group_consumer
import test_strict_windows_consumer

spec = importlib.util.spec_from_file_location(
    'facade_package', Path(__file__).with_name('check-facade-package.py'))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)


def document(names):
    return {'packages': [{'id': name, 'name': name, 'source': None} for name in names],
            'resolve': {'nodes': [{'id': name, 'features': features}
                                  for name, features in names.items()]}}


def rejects(doc, features, expected):
    try:
        acceptance.graph(doc, features)
    except ValueError as error:
        assert expected in str(error), error
    else:
        raise AssertionError('accepted graph regression: ' + expected)


def archive_regressions():
    consumer = Path('/tmp/facade-archive-test/consumer')
    current = acceptance.archives.version('brynja-crypto')
    roots = {'brynja-crypto': Path(f'/tmp/facade-archive-test/unpacked/brynja-crypto-{current}')}
    baseline = document({'facade-consumer': [], 'brynja-crypto': []})
    baseline['resolve']['root'] = 'facade-consumer'
    for package, version, root in zip(baseline['packages'], ('0.0.0', current),
                                      (consumer, roots['brynja-crypto'])):
        package.update(version=version, manifest_path=str(root / 'Cargo.toml'),
                       targets=[{'kind': ['lib'], 'src_path': str(root / 'src/lib.rs')}])
    acceptance.archive_graph(baseline, roots, consumer)
    changes = (
        ('version', '0.1.3', 'archive version/source drift'),
        ('source', 'registry+https://example.invalid', 'archive version/source drift'),
        ('manifest_path', '/checkout/crates/brynja-crypto/Cargo.toml', 'dependency escaped'),
        ('manifest_path', str(roots['brynja-crypto'] / '../outside/Cargo.toml'), 'dependency escaped'),
        ('name', 'unregistered-local-crate', 'unregistered archive'),
        ('name', 'facade-consumer', 'duplicate packaged identity'),
        ('id', 'facade-consumer', 'duplicate packaged identity'),
        ('targets', [], 'native/absent targets'),
        ('links', 'native-library', 'native/absent targets'),
        ('targets', [{'kind': ['custom-build'], 'src_path': '/tmp/build.rs'}], 'build script/proc macro'),
        ('targets', [{'kind': ['proc-macro'], 'src_path': '/tmp/lib.rs'}], 'build script/proc macro'),
        ('targets', [{'kind': ['lib'], 'src_path': '/checkout/src/lib.rs'}], 'source target escaped'),
    )
    mutants = []
    for field, value, expected in changes:
        changed = copy.deepcopy(baseline)
        changed['packages'][1][field] = value
        mutants.append((changed, expected))
    for nodes in ([], baseline['resolve']['nodes'] * 2,
                  baseline['resolve']['nodes'] + [{'id': 'unknown', 'features': []}]):
        changed = copy.deepcopy(baseline)
        changed['resolve']['nodes'] = nodes
        mutants.append((changed, 'resolved package population'))
    changed = copy.deepcopy(baseline)
    changed['resolve']['root'] = 'brynja-crypto'
    mutants.append((changed, 'unexpected downstream root'))
    for changed, expected in mutants:
        try:
            acceptance.archive_graph(changed, roots, consumer)
        except ValueError as error:
            assert expected in str(error), error
        else:
            raise AssertionError('accepted archive provenance regression: ' + expected)
    print(f'Extracted archive binding rejects {len(mutants)} identity/path/target regressions')


def ambient_config_regressions():
    with patch.dict(os.environ, {'TMPDIR': '/untrusted/shared/tmp'}):
        with acceptance.cargo_environment.private_directory(acceptance.ROOT) as directory:
            root = Path(directory)
            assert root.parent == acceptance.ROOT / 'target'
            assert root.stat().st_mode & 0o777 == 0o700
            consumer = root / 'nested/consumer'
            consumer.mkdir(parents=True)
            env = acceptance.clean_environment(root)
            acceptance.cargo_environment.check(consumer, env)
            for parent in (root, consumer):
                config_dir = parent / '.cargo'
                config_dir.mkdir()
                for name in ('config', 'config.toml'):
                    config = config_dir / name
                    config.write_text('[build]\nrustflags=["--cfg", "brynja_cpu_evidence"]\n'
                                      '[target.x86_64-unknown-linux-gnu]\nrunner="HIJACKED"\n')
                    try:
                        acceptance.run(['cargo', 'test'], consumer, env)
                    except ValueError as error:
                        assert 'ambient Cargo config' in str(error)
                    else:
                        raise AssertionError('ambient configuration reached subprocess')
                    config.unlink()
                config = config_dir / 'config.toml'
                config.symlink_to(root / 'missing')
                try:
                    acceptance.cargo_environment.check(consumer, env)
                except ValueError:
                    pass
                else:
                    raise AssertionError('dangling config link was accepted')
                config.unlink()
            home = Path(env['CARGO_HOME'])
            home.mkdir()
            for name in ('config', 'config.toml'):
                config = home / name
                config.write_text('[build]\nrustflags=["--cfg", "brynja_cpu_evidence"]\n')
                try:
                    acceptance.run(['cargo', 'test'], consumer, env)
                except ValueError as error:
                    assert 'ambient Cargo home config' in str(error)
                else:
                    raise AssertionError('Cargo home configuration reached subprocess')
                config.unlink()
            sandbox = root / 'unsafe'
            sandbox.mkdir()
            (sandbox / 'target').mkdir(mode=0o777)
            (sandbox / 'target').chmod(0o777)
            try:
                acceptance.cargo_environment.private_directory(sandbox)
            except ValueError:
                pass
            else:
                raise AssertionError('shared writable directory accepted')
    assert not root.exists()
    print('Private Cargo workspace rejects nine config/path hazards before subprocess launch')


def main():
    count = 0
    with patch('subprocess.run', side_effect=AssertionError('unexpected compilation')):
        test_facade_keccak.check()
        test_facade_sha2.check()
        test_facade_keccak_routes.check()
        test_facade_tuplehash.check()
        test_facade_parallelhash.check()
        test_facade_parallelhash.graph_checks(acceptance, document)
        test_facade_parallelhash_execution.check()
        test_facade_parallelhash_execution.graph_checks(acceptance, document)
        test_facade_sha3_execution.check()
        test_facade_sha2_execution.check()
        test_facade_kmac.check()
        test_facade_hardened_sha3.check()
        test_facade_scoped_sha2.check()
        test_legacy_execution_package.check(acceptance)
        test_legacy_hardened_package.check(acceptance)
        test_legacy_strict_package.check(acceptance)
        test_legacy_resident_package.check(acceptance)
        test_strict_public_consumer.check(acceptance)
        test_strict_accelerated_consumer.check(acceptance)
        test_strict_group_consumer.check(acceptance)
        test_strict_windows_consumer.check(acceptance)
        ambient_config_regressions()
        archive_regressions()
        baseline = document({'facade-consumer': [], 'brynja': [], 'brynja-crypto': []})
        acceptance.graph(baseline, [])
        for source in ('registry+https://example.invalid', 'git+https://example.invalid'):
            changed = copy.deepcopy(baseline)
            changed['packages'][1]['source'] = source
            rejects(changed, [], 'registry/git dependency')
            count += 1
        for name in ('brynja-crypto-cpu-std', 'brynja-hash-parallel-std',
                     'brynja-legacy', 'brynja-legacy-sha1'):
            rejects(document({name: []}), [], 'host or legacy')
            count += 1
        rejects(document({'brynja-hash-sha2': ['conformance-testing']}), [], 'conformance')
        rejects(document({'brynja-crypto-cpu': []}), [], 'CPU opt-in')
        rejects(baseline, ['cpu'], 'CPU opt-in')
        acceptance.graph(document({'brynja-crypto-cpu': []}), ['cpu'])
        count += 3
        for feature, (owner, leaf) in acceptance.policy.LEAVES.items():
            names = {owner: [leaf]}
            if feature != 'general-sha512-t':
                names['brynja-crypto-cpu'] = []
            acceptance.graph(document(names), [feature])
            names[owner] = []
            rejects(document(names), [feature], 'missing resolved leaf')
            count += 1
        with patch.dict(os.environ, {'RUSTFLAGS': '--cfg brynja_cpu_evidence',
                                    'CARGO_ENCODED_RUSTFLAGS': '-Ctarget-feature=+avx2',
                                    'CARGO_BUILD_TARGET': 'wrong-target',
                                    'CARGO_BUILD_BUILD_DIR': '/stale/cache',
                                    'BRYNJA_REQUIRE_SHA256_BATCH': '1'}):
            clean = acceptance.clean_environment(Path('/tmp/facade-env-test'))
            assert not any(k.startswith(('RUST', 'BRYNJA_')) for k in clean)
            assert set(k for k in clean if k.startswith('CARGO_')) == {
                'CARGO_HOME', 'CARGO_TARGET_DIR'}
        expected = 'test result: ok. 10 passed; 0 failed; 0 ignored;'
        for summary in (expected, '', expected.replace('10 passed', '0 passed'),
                        expected.replace('0 failed', '1 failed'),
                        expected.replace('0 ignored', '1 ignored')):
            with patch.object(acceptance, 'run', return_value=SimpleNamespace(stdout=summary)):
                if summary == expected:
                    acceptance.test_run(['cargo'], Path('.'), {}, 10)
                else:
                    try:
                        acceptance.test_run(['cargo'], Path('.'), {}, 10)
                    except ValueError as error:
                        assert 'test population changed' in str(error)
                    else:
                        raise AssertionError('accepted incomplete runtime population')
        assert acceptance.documentation().count('#[test]') == 2
        for text in ('', '```rust\nlet removed = ();\n```'):
            with patch.object(Path, 'read_text', return_value=text):
                try:
                    acceptance.documentation()
                except ValueError as error:
                    assert 'example population changed' in str(error)
                else:
                    raise AssertionError('accepted missing documentation examples')
    print(f'Facade package metadata rejects {count} graph regressions and hostile build environment')
    print('Runtime population and documentation extraction reject six omissions/failures')


if __name__ == '__main__':
    main()
