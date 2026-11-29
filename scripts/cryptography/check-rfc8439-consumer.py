"""Run one downstream RFC 8439 chain from registry archives, not checkout paths."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import tomllib

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
pkg = runpy.run_path(str(HERE / 'check-poly1305-packages.py'))['pkg']
vectors = runpy.run_path(str(HERE / 'check-chacha20poly1305-vectors.py'))
LEAVES = ('brynja-cipher-chacha', 'brynja-mac-poly1305', 'brynja-aead-chacha20poly1305')


def fixture(directory, route, versions, native):
    deps = dict(zip(('stream', 'mac', 'aead'), LEAVES)) if route == 'leaves' else {'subject': route}
    features = {'stream': ['hazmat-chacha20'], 'aead': [], 'mac': [],
                'subject': ['hazmat-chacha20', 'poly1305', 'chacha20poly1305']}
    if native:
        for alias in ('aead', 'subject'):
            features[alias].append('chacha20poly1305-' + native)
        features['stream'].append('chacha20-' + ('sse2' if native == 'x86' else 'neon'))
        features['mac'].append('poly1305-' + ('avx2' if native == 'x86' else 'neon'))
    manifest = ('[workspace]\n[package]\nname="rfc8439-consumer"\nversion="0.0.0"\n'
                'edition="2024"\npublish=false\n[lib]\nname="brynja_aead_chacha20poly1305"\n[dependencies]\n')
    for alias, name in deps.items():
        manifest += (f'{alias}={{package="{name}",version="={versions[name]}",default-features=false,'
                     f'features={json.dumps(features[alias])}}}\n')
    (directory / 'Cargo.toml').write_text(manifest)
    scope = 'subject::crypto' if route == 'brynja' else 'subject'
    imports = ('pub use {stream, mac};\n' if route == 'leaves' else
               f'pub use {scope}::{{chacha20 as stream, poly1305 as mac}};\n')
    aead = 'aead' if route == 'leaves' else scope + '::chacha20poly1305'
    (directory / 'src').mkdir()
    exports = 'Error, Opener, Sealer' + (', execution' if native else '')
    (directory / 'src/lib.rs').write_text(f'#![no_std]\npub mod limits;\n{imports}pub use {aead}::{{{exports}}};\n')
    shutil.copyfile(ROOT / 'assurance/rfc8439-consumer/limits.rs', directory / 'src/limits.rs')
    tests = directory / 'tests'
    support = tests / 'support'
    support.mkdir(parents=True)
    shutil.copyfile(ROOT / 'assurance/rfc8439-consumer/chain.rs', support / 'chain.rs')
    api = 'paired_api' if native else 'public_api'
    shutil.copyfile(ROOT / f'assurance/chacha20poly1305/src/{api}.rs', support / 'api.rs')
    cases = ['#[path="support/chain.rs"] mod chain;', '#[path="support/api.rs"] mod api;']
    for i, row in enumerate(vectors['records']()):
        args = [('' if j == 1 else '&') + str(list(data)) for j, data in enumerate(row)]
        call = ','.join(args[:5] + args[-1:])
        cases.append(f'#[test] fn rfc_{i}() {{chain::chain({",".join(args)});'
                     f'assert!(api::{api}({call}).is_some());}}')
    if native:
        # The RFC examples alone are too short to exercise the MAC group loop.
        row = vectors['differential_rows'](True)[-1]
        if min(map(len, (row[2], row[3]))) < 1024:
            raise ValueError('native control must exercise full groups in both AAD and payload')
        args = ','.join(('' if j == 1 else '&') + str(list(data)) for j, data in enumerate(row))
        if route == 'leaves':
            shutil.copyfile(ROOT / 'assurance/rfc8439-consumer/raw_native.rs', support / 'raw.rs')
            cases += ['#[path="support/raw.rs"] mod raw;',
                      f'#[test] fn standalone_native() {{raw::check({args});}}']
        cases.append(f'#[test] fn long_record() {{assert!(api::{api}({args}).is_some());}}')
    (tests / 'consumer.rs').write_text('\n'.join(cases))


def ownership(directory, cargo, base, env):
    probe = directory / 'src/bin/probe.rs'
    probe.parent.mkdir(exist_ok=True)
    cmd = cargo + ['check', '--bin', 'probe', *base, '--message-format=json']
    for header, good, bad, code in [
        ('fn check(k: brynja_aead_chacha20poly1305::mac::OneTimeKey)', 'drop(k.start());',
         'drop(k.start()); drop(k.start());', 'E0382'),
        ('fn check(s: &mut brynja_aead_chacha20poly1305::Sealer, b: &mut [u8;5], w: &mut [u8;4])',
         'let src = [0;4]; let _ = s.seal(&[], &src, &mut b[1..], w);',
         'let _ = s.seal(&[], &b[..4], &mut b[1..], w);', 'E0502'),
    ]:
        probe.write_text(header + '{' + good + '}\nfn main() {}\n')
        pkg.run(cmd, directory, env)
        probe.write_text(header + '{' + bad + '}\nfn main() {}\n')
        result = pkg.cargo_result(cmd, directory, env, timeout=90)
        if not pkg.diagnostic_matches(result, code):
            raise ValueError(f'expected ownership rejection {code} at the consumer probe')
    probe.unlink()


def main(native):
    with pkg.cargo_environment.private_directory(ROOT) as tmp:
        root = Path(tmp)
        env = pkg.isolated_env(root)
        versions = pkg.package_archives(root, pkg.MODERN, pkg.MATRIX[-1], env)
        archives = root / 'target/package'
        hashes = {name: hashlib.sha256((archives / f'{name}-{v}.crate').read_bytes()).hexdigest()
                  for name, v in versions.items()}
        for route in ('leaves', 'brynja-crypto', 'brynja'):
            directory = root / route
            directory.mkdir()
            fixture(directory, route, versions, native)
            for rust in (pkg.MATRIX[0], pkg.MATRIX[-1]):
                cargo = ['cargo', '+' + rust, '--config', 'source.crates-io.replace-with="staged"',
                         '--config', 'source.staged.local-registry=' + json.dumps(str(archives / 'tmp-registry'))]
                if not (directory / 'Cargo.lock').exists():
                    pkg.run(cargo + ['generate-lockfile', '--offline'], directory, env)
                base = ['--offline', '--locked']
                info = json.loads(pkg.run(cargo + ['metadata', '--format-version=1', *base], directory, env).stdout)
                locked = {p['name']: p for p in tomllib.loads((directory / 'Cargo.lock').read_text())['package']}
                names = set()
                for p in info['packages']:
                    if p['id'] == info['resolve']['root']:
                        continue
                    name = p['name']
                    if (not (p['source'] or '').startswith('registry+') or name not in hashes
                            or p['version'] != versions[name] or hashes[name] != locked[name].get('checksum')):
                        raise ValueError(f'unexpected non-archive dependency: {name}')
                    names.add(name)
                if not set(LEAVES) <= names or ('brynja-crypto-cpu' in names) != bool(native):
                    raise ValueError(f'{route}: unexpected RFC 8439 feature graph')
                result = pkg.run(cargo + ['test', *base, '--release', '--test', 'consumer'], directory, env)
                expected = 2 + int(bool(native)) + int(bool(native) and route == 'leaves')
                if f'test result: ok. {expected} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;' not in result.stdout:
                    raise ValueError('incomplete consumer replay')
                if not native:
                    pkg.run(cargo + ['check', '--lib', *base, '--target', 'thumbv7em-none-eabi'], directory, env)
                ownership(directory, cargo, base, env)
                label = native + ' paired' if native else 'portable'
                print(f'{route} Rust {rust}: {expected} packaged {label} tests passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for arch in ('x86', 'neon'):
        modes.add_argument('--native-' + arch, dest='native', action='store_const', const=arch,
                           help='require the named paired owner on this host')
    main(parser.parse_args().native)
