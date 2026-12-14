"""Check both BER import routes with only unpacked, offline Cargo archives."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import tarfile

import ber_answers
import ber_interop
import ber_matrix as matrix

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'assurance/ber-foundation/consumer'


def prepare(root, helpers, env, fixture=FIXTURE, package='ber-acceptance'):
    """Create an isolated consumer of the modern facade and leaf archives."""
    run = helpers['run']
    versions = helpers['package_archives'](root, helpers['MODERN'], matrix.ENDPOINTS[-1], env)
    consumer = root / package
    shutil.copytree(fixture / 'src', consumer / 'src')
    shutil.copyfile(fixture / 'Cargo.toml', consumer / 'Cargo.toml')
    (consumer / 'vendor').mkdir()
    with (consumer / 'Cargo.toml').open('a') as manifest:
        manifest.write('\n[patch.crates-io]\n')
        for name, version in versions.items():
            (root / 'unpacked' / f'{name}-{version}').rename(consumer / 'vendor' / name)
            manifest.write(f'{name} = {{ path = "vendor/{name}" }}\n')
    run(['cargo', '+' + matrix.MSRV, 'generate-lockfile', '--offline'], consumer, env)
    return consumer


def endpoints(consumer, helpers, env, interop):
    run = helpers['run']
    for version in matrix.ENDPOINTS:
        cargo = ['cargo', '+' + version]
        for route in ('baseline', *matrix.ROUTES):
            flags = ['--offline', '--locked', '--features', route]
            info = run([*cargo, 'metadata', '--format-version=1', *flags], consumer, env)
            matrix.graph(json.loads(info.stdout), consumer, route)
            run([*cargo, 'check', *flags, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            if route == 'baseline':
                print(f'BER {version} baseline: no BER dependency, Cortex-M PASS', flush=True)
                continue
            result = run([*cargo, 'test', *flags, '--release', '--lib', '--', '--show-output'], consumer, env)
            matrix.passed(route, result.stdout)
            rows = ber_answers.verify(result.stdout)
            if interop:
                ber_interop.compare_answers(rows)
            print(f'BER {version} {route}: archive graph, Cortex-M, '
                  f'{len(matrix.ROUTES[route])} consumer cases and {sum(rows.values())} wire answers PASS', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ber-interop', action='store_true', help='also cross-check public answers with pinned pyasn1')
    parser.add_argument('--export', type=Path, metavar='NEW_TAR', help='export verified offline hosted inputs')
    args = parser.parse_args()
    if args.ber_interop:
        ber_interop.verified_version()
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        env = helpers['isolated_env'](root)
        consumer = prepare(root, helpers, env)
        endpoints(consumer, helpers, env, args.ber_interop)
        if args.export:
            with tarfile.open(args.export, 'x:') as archive:
                for name in ('Cargo.toml', 'Cargo.lock', 'src', 'vendor'):
                    archive.add(consumer / name, arcname=name)
                for name in ('der_hosted.py', 'ber_matrix.py'):
                    archive.add(Path(__file__).with_name(name), arcname=name)


if __name__ == '__main__':
    main()
