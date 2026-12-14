"""Run from an extracted codec or joint X.690 --export bundle in a fresh directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


SUITES = {'der_foundation_consumer': 38, 'asn1': 9, 'der_reader': 14,
          'direct_asn1': 9, 'direct_der_reader': 14, 'asn1_contents': 5, 'ber_framing': 12,
          'ber_values': 11, 'ber_temporal': 9, 'ber_strings': 10, 'ber_schema': 11,
          'ber_associated': 4, 'ber_stream': 6, 'ber_tags': 2,
          'ber_write_framing': 4, 'ber_write_values': 11, 'ber_write_schema': 7,
          'ber_write_stream': 6, 'ber_write_secret': 8}
ARM = 'aarch64-unknown-linux-musl'
RV = 'riscv64gc-unknown-linux-gnu'
WIN = 'x86_64-pc-windows-msvc'


def acceptance(cargo, run, root, target, matrix, package, prefix):
    """Rebuild each route with its own active dependency and feature graph."""
    for route in matrix.ROUTES:
        flags = ['--locked', '--offline', '--features', route]
        graph = json.loads(run(cargo + ['metadata', *flags, '--format-version', '1']))
        matrix.graph(graph, root, route)
        out = run(cargo + ['test', *flags, '--release', '--lib', '--no-run',
                           '--target', target, '--message-format=json'])
        exe, = executables(out)
        if exe[0] != package:
            raise ValueError(f'{route}: not the exported {package} consumer')
        yield prefix + route.replace('-', '_'), exe[1], route


def executables(output):
    for obj in map(json.loads, output.splitlines()):
        if obj.get('reason') == 'compiler-artifact' and obj.get('executable') and obj['profile']['test']:
            yield obj['target']['name'], Path(obj['executable']), None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    bundle = parser.add_mutually_exclusive_group()
    bundle.add_argument('--ber-consumer', action='store_true', help='use the separate BER acceptance export')
    bundle.add_argument('--cer-consumer', action='store_true', help='use the separate CER reader and writer export')
    bundle.add_argument('--x690-consumer', action='store_true', help='use the joint X.690 acceptance export')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--qemu', choices=(ARM, RV))
    group.add_argument('--stage-windows', type=Path, help='cross-link only; never records an execution')
    parser.add_argument('--keep-qemu-binaries', type=Path, help='retain the tested ELFs in a new directory for native replay')
    args = parser.parse_args()
    if args.keep_qemu_binaries and not args.qemu:
        parser.error('--keep-qemu-binaries needs --qemu')
    if args.keep_qemu_binaries:
        args.keep_qemu_binaries.mkdir()
    root = Path(__file__).resolve().parent
    suites = SUITES
    routes = None
    if args.ber_consumer:
        import ber_matrix
        routes = (ber_matrix, 'ber_acceptance', 'accept_')
        suites = ber_matrix.SUITES
    elif args.x690_consumer:
        import x690_matrix
        routes = (x690_matrix, 'x690_acceptance', 'x690_')
        suites = x690_matrix.SUITES
    elif args.cer_consumer:
        import cer_matrix
        suites = cer_matrix.SUITES
    names = ('brynja-pki', 'brynja-encoding-der', 'brynja-core', 'brynja-encoding-asn1', 'brynja-encoding-ber')
    expected = {name: root / 'vendor' / name / 'Cargo.toml' for name in names}
    expected['der-foundation-consumer'] = root / 'Cargo.toml'
    home = root / 'empty-cargo-home'
    home.mkdir(exist_ok=True)
    for parent in (root, *root.parents):
        for conf in ('config', 'config.toml'):
            if os.path.lexists(parent / '.cargo' / conf) or os.path.lexists(home / conf):
                raise ValueError('ambient Cargo configuration in hosted check')
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'RUSTUP_HOME', 'SYSTEMROOT', 'USERPROFILE', 'TEMP', 'TMP')
           if k in os.environ}
    env.update(CARGO_HOME=str(home), CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0', LC_ALL='C')

    def run(command):
        return subprocess.run(command, cwd=root, env=env, text=True, stdout=subprocess.PIPE,
                              check=True, timeout=300).stdout

    runner = []
    if args.qemu == ARM:
        env['CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER'] = 'rust-lld'
        runner = ['qemu-aarch64']
    if args.qemu == RV:
        linker = shutil.which('riscv64-linux-gnu-gcc') or shutil.which('riscv64-suse-linux-gcc')
        if not linker:
            raise ValueError('RV64 GNU linker required')
        env.update(CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=linker, RUSTFLAGS='-C target-feature=+crt-static')
        runner = ['qemu-riscv64']
    if args.stage_windows:
        sdk = Path.home() / '.cache/cargo-xwin'
        env['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'] = str(sdk / 'lld-link')
        env['RUSTFLAGS'] = ' '.join('-Lnative=' + str(sdk / 'xwin' / part / 'x86_64')
                                    for part in ('crt/lib', 'sdk/lib/ucrt', 'sdk/lib/um'))
        args.stage_windows.mkdir()
    for version in ('1.90.0', '1.100.1'):
        host, = (line[6:] for line in run(['rustc', '+' + version, '-vV']).splitlines() if line.startswith('host: '))
        target = args.qemu or (WIN if args.stage_windows else host)
        cargo = ['cargo', '+' + version]
        if routes:
            binaries = acceptance(cargo, run, root, target, *routes)
        else:
            flags = ['--locked', '--offline', '--features', 'secret-output']
            graph = json.loads(run(cargo + ['metadata', *flags, '--format-version', '1']))
            if args.cer_consumer:
                cer_matrix.graph(graph, root, guarded=True)
            elif (len(graph['packages']) != len(expected) or any(
                    p['source'] is not None or Path(p['manifest_path']).resolve() != expected.get(p['name'])
                    for p in graph['packages'])):
                raise ValueError('hosted dependencies are not the five exported archives')
            out = run(cargo + ['test', *flags, '--release', '--tests', '--no-run', '--target', target,
                               '--message-format=json'])
            binaries = executables(out)
        seen = set()
        for suite, exe, route in binaries:
            if suite not in suites or suite in seen:
                raise ValueError('unexpected or duplicate test executable: ' + suite)
            seen.add(suite)
            digest = hashlib.sha256(exe.read_bytes()).hexdigest()
            if args.stage_windows:
                shutil.copyfile(exe, args.stage_windows / f'{version}-{suite}.exe')
                print(target, 'build-only', version, suite, '-', digest, sep='\t')
                continue
            result = run([*runner, str(exe), '--test-threads=1'])
            if route:
                routes[0].passed(route, result)
            if args.cer_consumer:
                cer_matrix.passed([suite], result)
            marker = f'test result: ok. {suites[suite]} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
            if not any(line.startswith(marker) for line in result.splitlines()):
                raise ValueError('incomplete hosted suite: ' + suite)
            if args.keep_qemu_binaries:
                shutil.copy(exe, args.keep_qemu_binaries / f'{version}-{suite}')
            print(target, 'qemu-user' if runner else 'native', version, suite, suites[suite], digest, sep='\t')
        if seen != suites.keys():
            raise ValueError('incomplete hosted executable set')


if __name__ == '__main__':
    main()
