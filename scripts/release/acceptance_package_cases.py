"""Check optional dependency closure for staged public-package fixtures."""
import importlib.util
from pathlib import Path
import tempfile
import tomllib
from unittest.mock import patch

import acceptance_fixture_tests as fixtures


def package_optional_closure(metadata):
    spec = importlib.util.spec_from_file_location('packaged_sha3', metadata.ROOT / 'scripts/sha3/check-sha3-execution.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fixtures.sha3_external_cases(module)
    class BeforeCargo(Exception):
        pass
    for extras in ((), ('brynja-mac-kmac',), ('brynja-hash-tuple',),
                   ('brynja-hash-parallel', 'brynja-hash-parallel-std')):
        copied = []
        with tempfile.TemporaryDirectory(prefix='brynja-package-inventory-') as directory, \
                patch.object(module, 'PACKAGES', (*module.PACKAGES, *extras)), \
                patch.object(module.shutil, 'copytree', side_effect=lambda source, *_args, **_kw: copied.append(Path(source).name)), \
                patch.object(module, 'run', side_effect=BeforeCargo):
            try:
                module.package(Path(directory), {})
            except BeforeCargo:
                pass
            else:
                raise AssertionError('package inventory did not reach compilation boundary')
        assert len(copied) == len(set(copied)), copied
        assert {'brynja-mac-kmac', 'brynja-hash-tuple', 'brynja-mac-hmac'} <= set(copied)
        for name in copied:
            manifest = tomllib.loads((metadata.ROOT / 'crates' / name / 'Cargo.toml').read_text())
            for dependency in manifest.get('dependencies', {}):
                assert dependency in copied, (name, dependency)
    print('Four package-family inventories retain optional manifest closure without duplicate copies or crypto execution')


def hosted_package_optional_closure(metadata):
    spec = importlib.util.spec_from_file_location(
        'packaged_hosted_cpu', metadata.ROOT / 'scripts/cpu/check-hosted-execution.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def check_inventory(packages):
        copied = []
        with tempfile.TemporaryDirectory(prefix='brynja-hosted-inventory-') as directory, \
                patch.object(module, 'PACKAGES', packages), \
                patch.object(module.shutil, 'copytree', side_effect=lambda source, *_args, **_kw: copied.append(Path(source).name)):
            module.isolated(Path(directory))
        assert len(copied) == len(set(copied)), copied
        for name in copied:
            manifest = tomllib.loads((metadata.ROOT / 'crates' / name / 'Cargo.toml').read_text())
            # Cargo resolves optional manifest edges even when their features
            # are disabled. Inspect the actual copied set, not active features.
            for dependency in manifest.get('dependencies', {}):
                assert dependency in copied, (name, dependency)

    check_inventory(module.PACKAGES)
    for missing in ('brynja-mac-kmac', 'brynja-hash-tuple', 'brynja-mac-hmac'):
        try:
            check_inventory(tuple(name for name in module.PACKAGES if name != missing))
        except AssertionError as error:
            assert error.args == ((module.HOST, missing),), error.args
        else:
            raise AssertionError('missing optional hosted dependency escaped: ' + missing)
    print('Hosted package inventory retains optional dependencies and rejects three omission regressions')


def sha2_package_optional_closure(metadata):
    spec = importlib.util.spec_from_file_location('packaged_sha2', metadata.ROOT / 'scripts/sha2/check-sha2-execution.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    def check(packages):
        for name in packages:
            manifest = tomllib.loads((metadata.ROOT / 'crates' / name / 'Cargo.toml').read_text())
            for dependency in manifest.get('dependencies', {}):
                assert dependency in packages, (name, dependency)
    check(module.PACKAGES)
    try:
        check(tuple(name for name in module.PACKAGES if name != 'brynja-mac-hmac'))
    except AssertionError as error:
        assert error.args == (('brynja-crypto-cpu-std', 'brynja-mac-hmac'),)
    else:
        raise AssertionError('missing optional HMAC dependency escaped SHA-2 package check')


def public_acceptance_package_closure(metadata):
    for module in (metadata.sha256_public_api, metadata.sha2_public_api,
                   metadata.sha3_public_api):
        def check(packages):
            names = {name for name, _version, _required in packages}
            for name in names:
                manifest = tomllib.loads((metadata.ROOT / 'crates' / name / 'Cargo.toml').read_text())
                for dependency in manifest.get('dependencies', {}):
                    assert dependency in names, (name, dependency)
        check(module.PACKAGING_PACKAGES)
        try:
            check(tuple(row for row in module.PACKAGING_PACKAGES if row[0] != 'brynja-mac-hmac'))
        except AssertionError as error:
            assert error.args[0][1] == 'brynja-mac-hmac', error.args
        else:
            raise AssertionError('missing HMAC escaped public acceptance inventory')
    print('Three public package inventories retain optional HMAC and reject its omission')
