"""Run one downstream RFC 8439 chain from registry archives, not checkout paths."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import tomllib
import subprocess

import rfc8439_native_replay as replay

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
pkg = runpy.run_path(str(HERE / 'check-poly1305-packages.py'))['pkg']
vectors = runpy.run_path(str(HERE / 'check-chacha20poly1305-vectors.py'))
LEAVES = ('brynja-cipher-chacha', 'brynja-mac-poly1305', 'brynja-aead-chacha20poly1305')


def long_oracle():
    data = (ROOT / 'assurance/rfc8439-consumer/long-oracle.tsv').read_bytes()
    if hashlib.sha256(data).hexdigest() != '10fe80268f44cf8f139849365349659a277dbb359584b92536a9b1962f03349e':
        raise ValueError('long RFC 8439 oracle record changed')
    row = [bytes.fromhex(s) for s in data.decode('ascii').rstrip('\n').split('\t')]
    if [len(v) for v in row] != [32, 12, 1025, 1500, 1500, 16]:
        raise ValueError('unexpected oracle shape')
    return row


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
                'edition="2024"\npublish=false\n[lib]\nname="brynja_aead_chacha20poly1305"\n'
                '[features]\npaired-consumer=[]\ndefault=' + ('["paired-consumer"]' if native else '[]') + '\n[dependencies]\n')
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
    shutil.copyfile(ROOT / 'assurance/rfc8439-consumer/rejection.rs', support / 'rejection.rs')
    api = 'paired_api' if native else 'public_api'
    shutil.copyfile(ROOT / f'assurance/chacha20poly1305/src/{api}.rs', support / 'api.rs')
    cases = ['#[path="support/chain.rs"] mod chain;', '#[path="support/api.rs"] mod api;',
             '#[path="support/rejection.rs"] mod rejection;']
    for i, row in enumerate(vectors['records']()):
        args = [('' if j == 1 else '&') + str(list(data)) for j, data in enumerate(row)]
        call = ','.join(args[:5] + args[-1:])
        cases.append(f'#[test] fn rfc_{i}() {{chain::chain({",".join(args)});'
                     f'assert!(api::{api}({call}).is_some());'
                     f'rejection::check({",".join(args[:3] + [args[4], args[-1]])});}}')
    if native:
        # The RFC examples alone are too short to exercise the MAC group loop.
        row = long_oracle()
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


def windows_config(rust, sdk):
    # Trust the explicitly supplied Microsoft library tree and the installed
    # compiler's own linker. Do not inherit RUSTFLAGS or enable AVX2 globally.
    sysroot = Path(subprocess.check_output(['rustc', '+' + rust, '--print', 'sysroot'], text=True).strip())
    host, = [s.removeprefix('host: ') for s in subprocess.check_output(
        ['rustc', '+' + rust, '-vV'], text=True).splitlines() if s.startswith('host: ')]
    linker = (sysroot / 'lib/rustlib' / host / 'bin/rust-lld').resolve(strict=True)
    dirs = [(sdk / p).resolve(strict=True) for p in ('crt/lib/x86_64', 'sdk/lib/um/x86_64', 'sdk/lib/ucrt/x86_64')]
    key = 'target.' + replay.TARGET
    return ['--config', key + '.linker=' + json.dumps(str(linker)),
            '--config', key + '.rustflags=' + json.dumps(['-Lnative=' + str(d) for d in dirs])]


def executable(cargo, base, directory, env):
    result = pkg.run(cargo + ['test', *base, '--release', '--test', 'consumer', '--no-run',
                              '--message-format=json'], directory, env)
    exe, = [Path(row['executable']) for row in map(json.loads, result.stdout.splitlines())
            if row.get('reason') == 'compiler-artifact' and row['target']['kind'] == ['test']
            and row['target']['name'] == 'consumer' and row.get('executable')]
    return exe


def export_executable(cargo, base, directory, env, export, route, rust, mode, target):
    exe = executable(cargo, base, directory, env)
    suffix = replay.PLATFORMS[target][-1]
    if exe.suffix != suffix:
        raise ValueError('unexpected executable suffix')
    name = f'{route}-{rust}-{mode}{suffix}'
    shutil.copy2(exe, export / name)
    return f'{replay.digest(export / name)}  {name}\n'


def main(native, export=None, sdk=None, host_only=False, target=replay.TARGET):
    if export is not None:
        export.mkdir(exist_ok=False)
    entries = []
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
                if export is not None and target == replay.TARGET:
                    cargo += windows_config(rust, sdk)
                elif export is not None:
                    cargo += ['--config', f'target.{target}.linker="rust-lld"']
                platform = ['--filter-platform', target] if export is not None else []
                info = json.loads(pkg.run(cargo + ['metadata', '--format-version=1', *base, *platform], directory, env).stdout)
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
                if export is not None:
                    base += ['--target', target]
                    ownership(directory, cargo, base, env)
                    entries.append(export_executable(cargo, base, directory, env, export, route, rust, native or 'portable', target))
                    continue
                exe = executable(cargo, base, directory, env)
                before = replay.digest(exe)
                result = pkg.run([exe, '--test-threads=1'], directory, env)
                names = replay.expected_tests(native or 'portable', route)
                replay.verify_output(result.stdout, names)
                if replay.digest(exe) != before:
                    raise ValueError('consumer executable changed during host replay')
                if not native and not host_only:
                    pkg.run(cargo + ['check', '--lib', *base, '--target', 'thumbv7em-none-eabi'], directory, env)
                ownership(directory, cargo, base, env)
                host, = [s.removeprefix('host: ') for s in subprocess.check_output(
                    ['rustc', '+' + rust, '-vV'], text=True).splitlines() if s.startswith('host: ')]
                print(f'{host}\t{native or "portable"}\t{route}\t{rust}\t{len(names)}\t{before}', flush=True)
    if export is not None:
        raw = ''.join(entries).encode('ascii')
        signature = hashlib.sha256(raw).hexdigest()
        (export / 'SHA256SUMS').write_bytes(raw)
        replay.manifest(export, native or 'portable', target=target, trusted_digest=signature)
        print(f'Builder manifest SHA-256: {signature}')
        print(f'Exported six {target} test executables; target replay is still required.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for arch in ('x86', 'neon'):
        modes.add_argument('--native-' + arch, dest='native', action='store_const', const=arch,
                           help='require the named paired owner on this host')
    exports = parser.add_mutually_exclusive_group()
    exports.add_argument('--export-windows', type=Path, metavar='NEW_DIR')
    exports.add_argument('--export-linux-arm', type=Path, metavar='NEW_DIR')
    parser.add_argument('--msvc-sdk', type=Path, metavar='LIBRARY_ROOT')
    parser.add_argument('--host-only', action='store_true', help='host package replay only; no Cortex-M claim')
    parser.add_argument('--verify-oracle', action='store_true', help='independently rederive the pinned long record and exit')
    args = parser.parse_args()
    export = args.export_windows or args.export_linux_arm
    if args.export_linux_arm and args.native == 'x86':
        parser.error('Linux ARM export needs portable or neon mode')
    if ((args.export_windows is None) != (args.msvc_sdk is None)
            or (args.export_windows is not None and args.native == 'neon')):
        parser.error('Windows export needs a new directory, an MSVC library root and portable or x86 mode')
    if args.verify_oracle:
        if args.native or export or args.host_only:
            parser.error('verify the oracle separately from a package replay')
        if long_oracle() != vectors['differential_rows'](True)[-1]:
            raise ValueError('independent long-record oracle mismatch')
        print('Pinned long record matches the independent AEAD oracle.')
    else:
        if args.host_only and export:
            parser.error('host-only is not a cross-build')
        main(args.native, export, args.msvc_sdk, args.host_only, replay.ARM if args.export_linux_arm else replay.TARGET)
