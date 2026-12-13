"""Packaged consumer fixtures and their shared public API runner."""

import importlib.util
from pathlib import Path
import tempfile
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'public_api', Path(__file__).with_name('check-hkdf-public-api.py'))
api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api)


class ConsumerFixtureCases:
    def test_der_reader_contract_is_the_only_packaged_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            crate = api.shutil.copytree(api.ROOT / 'crates/brynja-encoding-der', Path(tmp) / 'der')
            notice, test = 'LICENSE-UNICODE', 'tests/reader_contract.rs'
            for extra in ([test], [notice], [notice, 'tests/**/*.rs'], [notice, test, 'tests/other.rs']):
                pkg = {'name': 'brynja-encoding-der', 'include': [*api.PACKAGE_INPUTS, *extra]}
                with patch.object(api.tomllib, 'loads', return_value={'package': pkg}), self.assertRaises(ValueError):
                    api.package_files(crate)
            self.assertIn(Path('REFERENCE.md'), api.package_files(crate))
            for name, message in [(notice, notice), (test, 'standalone reader contract'), ('REFERENCE.md', 'REFERENCE.md')]:
                held = (crate / name).rename(crate / 'held')
                self.assertRaisesRegex(ValueError, message, api.package_files, crate)
                held.rename(crate / name)

    def aes_package_fixture(self, root, *, wide=False):
        patterns = list(api.AES_FIXTURE_SETS) if wide else [api.AES_FIXTURE_PATTERN]
        crate = self.package_fixture(root, [*api.PACKAGE_INPUTS, 'tests/**/*.rs', *patterns])
        manifest = crate / 'Cargo.toml'
        manifest.write_text(manifest.read_text().replace('package-selection-fixture', 'brynja-crypto'))
        for pattern in patterns:
            fixtures = crate / Path(pattern).parent
            fixtures.mkdir(parents=True)
            for name in api.AES_FIXTURE_SETS[pattern]:
                (fixtures / name).write_text('synthetic fixture\n')
        return crate, crate / 'tests/fixtures/aes128'

    def test_wide_fixture_selection_is_exact_for_each_width(self):
        for bits in (128, 192, 256):
            for change in ('missing', 'extra', 'symlink', 'other-crate', 'broad-glob', 'omit-width'):
                with self.subTest(bits=bits, change=change), tempfile.TemporaryDirectory() as temporary:
                    crate, _ = self.aes_package_fixture(Path(temporary) / 'source', wide=True)
                    selected = api.package_files(crate)
                    fixtures = {p for p in selected if p.is_relative_to('tests/fixtures')}
                    self.assertEqual(fixtures, {
                        Path(f'tests/fixtures/aes{width}') / name
                        for width in (128, 192, 256)
                        for name in ('README.md', f'ECBGFSbox{width}.rsp', f'ECBKeySbox{width}.rsp',
                                     f'ECBVarKey{width}.rsp', f'ECBVarTxt{width}.rsp')})
                    target = crate / f'tests/fixtures/aes{bits}/ECBVarKey{bits}.rsp'
                    if change == 'missing':
                        target.unlink()
                    elif change == 'extra':
                        (target.parent / 'notes.key').write_text('not a vector')
                    elif change == 'symlink':
                        target.unlink()
                        target.symlink_to(target.parent / 'README.md')
                    else:
                        manifest = crate / 'Cargo.toml'
                        old, new = {
                            'other-crate': ('brynja-crypto', 'brynja-core'),
                            'broad-glob': (f'tests/fixtures/aes{bits}/*', 'tests/fixtures/**/*'),
                            'omit-width': (f', "tests/fixtures/aes{bits}/*"', ''),
                        }[change]
                        self.assertIn(old, manifest.read_text())
                        manifest.write_text(manifest.read_text().replace(old, new))
                    with patch.object(api, 'run') as process, self.assertRaises(ValueError):
                        api.package_files(crate)
                    process.assert_not_called()

    def test_archived_wide_fixtures_must_match_source(self):
        for bits in (128, 192, 256):
            for change in ('missing', 'changed', 'extra'):
                with self.subTest(bits=bits, change=change), tempfile.TemporaryDirectory() as temporary:
                    base = Path(temporary)
                    crate, _ = self.aes_package_fixture(base / 'source', wide=True)
                    archive = base / 'unpacked'
                    for path in api.package_files(crate):
                        target = archive / path
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes((crate / path).read_bytes())
                    (archive / 'Cargo.toml.orig').write_bytes((crate / 'Cargo.toml').read_bytes())
                    api.check_packaged_inputs(crate, archive)
                    target = archive / f'tests/fixtures/aes{bits}/ECBVarKey{bits}.rsp'
                    if change == 'missing':
                        target.unlink()
                    elif change == 'changed':
                        target.write_text('altered vector')
                    else:
                        (target.parent / 'notes.key').write_text('unreviewed input')
                    with self.assertRaisesRegex(ValueError, 'archive'):
                        api.check_packaged_inputs(crate, archive)

    def test_aes_fixture_include_is_component_specific_and_exact(self):
        for change in ('missing', 'extra', 'symlink', 'other-crate', 'broad-glob'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                crate, fixtures = self.aes_package_fixture(Path(temporary) / 'source')
                self.assertTrue({Path('tests/fixtures/aes128') / name for name in api.AES_FIXTURES}
                                <= api.package_files(crate))
                if change == 'missing':
                    (fixtures / 'ECBVarKey128.rsp').unlink()
                elif change == 'extra':
                    (fixtures / 'notes.key').write_text('not a vector')
                elif change == 'symlink':
                    (fixtures / 'ECBVarKey128.rsp').unlink()
                    (fixtures / 'ECBVarKey128.rsp').symlink_to(fixtures / 'README.md')
                else:
                    manifest = crate / 'Cargo.toml'
                    old, new = (('brynja-crypto', 'brynja-core') if change == 'other-crate'
                                else (api.AES_FIXTURE_PATTERN, 'tests/fixtures/**/*'))
                    manifest.write_text(manifest.read_text().replace(old, new))
                with patch.object(api, 'run') as process, self.assertRaises(ValueError):
                    api.package_files(crate)
                process.assert_not_called()

    def test_archived_aes_fixtures_must_match_source(self):
        for change in ('missing', 'changed', 'extra'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                crate, _ = self.aes_package_fixture(base / 'source')
                archive = base / 'unpacked'
                for path in api.package_files(crate):
                    target = archive / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes((crate / path).read_bytes())
                (archive / 'Cargo.toml.orig').write_bytes((crate / 'Cargo.toml').read_bytes())
                api.check_packaged_inputs(crate, archive)
                target = archive / 'tests/fixtures/aes128/ECBVarKey128.rsp'
                if change == 'missing':
                    target.unlink()
                elif change == 'changed':
                    target.write_text('altered vector')
                else:
                    (target.parent / 'notes.key').write_text('unreviewed input')
                with self.assertRaisesRegex(ValueError, 'archive'):
                    api.check_packaged_inputs(crate, archive)
