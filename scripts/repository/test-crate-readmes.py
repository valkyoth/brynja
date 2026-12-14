#!/usr/bin/env python3
"""Mutation checks for documentation status, installation and example coverage."""
import importlib.util
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('readmes', Path(__file__).with_name('check-crate-readmes.py'))
readmes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readmes)


def main():
    path = readmes.ROOT / 'crates/brynja-hash-sha2/README.md'
    original = path.read_text()
    before_use = original.index('## Use')
    first_table = original.index('## Cryptography Verification Status')
    status = original[first_table:before_use]
    mutants = [
        original.replace(readmes.DIRECTORY, '[Official](https://example.invalid)'),
        original.replace('\n> Use `brynja::crypto::sha2`', '\nUse `brynja::crypto::sha2`'),
        original.replace('# brynja-hash-sha2\n', '# wrong-crate\n'),
        original.replace('Security-first, first-party Rust', 'Incorrect shared header'),
        original.replace('Independently verified', 'Review omitted'),
        original.replace('Implemented |', 'Unknown |'),
        original.replace('| ✅ Implemented |', '| Implemented |', 1),
        original.replace('| ❌ No |', '| No |', 1),
        original + '\nImplemented in the development checkout.\n',
        original + '\nThis crate is not yet published.\n',
        original.replace(status, '') + '\n' + status,
        original.replace('Hardware and SIMD', 'Unclassified dispatch'),
        original + '\nv0.24.38 introduced this feature.\n',
        original + '\n```toml\nbrynja = "0.20"\n```\n',
        original + '\n```toml\nbrynja-hash-sha2 = { version = "0.1" }\n```\n',
        original.replace('```rust', '```rust,no_run', 1),
        original.replace('```rust', '```rust,ignore', 1),
        original + '\n[Missing](https://github.com/valkyoth/brynja/blob/main/docs/absent-readme-test.md)\n',
        original.replace('https://crates.io/crates/brynja-hash-sha2"', 'https://crates.io/crates/brynja"'),
        original.replace('https://docs.rs/brynja-hash-sha2"', 'https://docs.rs/brynja"'),
        original.replace(readmes.IMAGE, '../../.github/images/brynja.webp'),
        original.replace('<img width="840"', '<img width="0"'),
        original + '\n[Repository-only relative link](../../docs/RELEASE_PLAN.md)\n',
    ]
    method = Path.read_text
    directory = (readmes.ROOT / 'README.md').read_text()
    names = {p.parent.name for p in (readmes.ROOT / 'crates').glob('*/Cargo.toml')}
    row = next(line for line in directory.splitlines() if line.startswith('| [`brynja-core`]'))
    for changed in (directory.replace(row, ''), directory.replace(row, row + '\n' + row),
                    directory.replace(row, row.replace('crates/brynja-core/README', 'crates/brynja/README')),
                    directory.replace(row, row.replace('crates.io/crates/brynja-core', 'crates.io/crates/brynja-cores'))):
        try:
            readmes.listed_packages(changed, names)
        except ValueError:
            continue
        raise AssertionError('invalid directory accepted')
    for index, changed in enumerate(mutants):
        assert changed != original
        def text(subject, *args, **kwargs):
            return changed if subject == path else method(subject, *args, **kwargs)
        with patch.object(Path, 'read_text', text):
            try:
                readmes.validate()
            except ValueError:
                continue
        raise AssertionError(f'README regression {index} escaped')
    # Common corruption must not pass just because every header matches.
    for old, new in ((readmes.IMAGE, 'https://example.invalid/logo.webp'),
                     ('alt="Brynja security-first Rust cryptography and secure protocols overview"', 'alt=""')):
        def shared_image(subject, *args, **kwargs):
            return method(subject, *args, **kwargs).replace(old, new)
        with patch.object(Path, 'read_text', shared_image):
            try:
                readmes.validate()
            except ValueError:
                continue
        raise AssertionError('shared broken image accepted')
    # Private tools need source links; selected public archives use their own registry page.
    for name in ('brynja-xtask', 'brynja-aead-gcm'):
        path = readmes.ROOT / 'crates' / name / 'README.md'
        before = path.read_text()
        source = f'https://github.com/valkyoth/brynja/tree/main/crates/{name}'
        registry = f'https://crates.io/crates/{name}'
        changed = (before.replace(source, registry) if name == 'brynja-xtask'
                   else before.replace(registry, source))
        assert changed != before
        with patch.object(Path, 'read_text', lambda subject, *a, **kw:
                          changed if subject == path else method(subject, *a, **kw)):
            try:
                readmes.validate()
            except ValueError as exc:
                assert 'shared header/title' in str(exc)
            else:
                raise AssertionError('wrong package navigation accepted')
    # Placeholder crates retain an honest, crate-specific build example.
    boundary = readmes.ROOT / 'crates/brynja-tls13/README.md'
    before = boundary.read_text()
    changed = before.replace('cargo test --locked -p brynja-tls13', 'cargo test --locked -p brynja')
    with patch.object(Path, 'read_text', lambda subject, *a, **kw:
                      changed if subject == boundary else method(subject, *a, **kw)):
        try:
            readmes.validate()
        except ValueError:
            pass
        else:
            raise AssertionError('unrelated placeholder example accepted')
    # Missing wrapper/source coverage is independently exercised by the scope
    # tests; the baseline must keep both that validator and real rustdoc runs.
    commands = (readmes.ROOT / 'scripts/checks.sh').read_text().splitlines()
    for command in ('python3 scripts/repository/check-crate-readmes.py',
                    'python3 scripts/repository/test-crate-readmes.py',
                    'cargo test --locked --offline --manifest-path assurance/crate-readmes/Cargo.toml --doc'):
        assert commands.count(command) == 1
    package_checks = (readmes.ROOT / 'scripts/repository/check-packages.sh').read_text().splitlines()
    assert package_checks.count('python3 scripts/repository/check-crate-readmes.py') == 1
    print('Crate README checks reject directory, routing, header, status, example and link regressions')


if __name__ == '__main__':
    main()
