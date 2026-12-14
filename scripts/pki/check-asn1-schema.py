"""Check the unpublished schema archive on both Rust endpoints; optionally export it."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import tomllib

import schema_hosted as hosted

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, help='new directory for native replay')
    args = parser.parse_args()
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        bundle = root / 'bundle'
        env = helpers['isolated_env'](root)
        run = helpers['run']
        package = hosted.PACKAGE
        manifest = ROOT / 'crates' / package / 'Cargo.toml'
        version = tomllib.loads(manifest.read_text())['package']['version']
        prefix = f'{package}-{version}'
        cargo = ['cargo', '+' + hosted.ENDPOINTS[-1]]
        flags = ['--offline', '--locked']
        metadata = run(cargo + ['metadata', *flags, '--no-deps', '--format-version=1'], ROOT, env)
        for entry in json.loads(metadata.stdout)['packages']:
            if any(d['name'] == package for d in entry['dependencies']):
                raise ValueError(f"{entry['name']} unexpectedly depends on the standalone model")
        # Cargo resolves the whole workspace while packing. Only that step
        # needs the local offline index; all consumer builds use empty homes.
        packing = dict(env, CARGO_HOME=os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')))
        run(cargo + ['package', *flags, '--no-verify', '--allow-dirty', '-p', package], ROOT, packing)
        archive = root / 'target/package' / (prefix + '.crate')
        helpers['unpack'](archive, bundle, prefix)
        (bundle / prefix).rename(bundle / 'schema')
        shutil.copytree(ROOT / 'assurance/asn1-schema/consumer', bundle / 'consumer',
                        ignore=shutil.ignore_patterns('target'))
        shutil.copyfile(Path(hosted.__file__), bundle / 'schema_hosted.py')
        run(['cargo', '+' + hosted.ENDPOINTS[0], 'generate-lockfile', '--offline'],
            bundle / 'consumer', env)
        for endpoint in hosted.ENDPOINTS:
            run(['cargo', '+' + endpoint, 'check', *flags, '-p', package, '--lib',
                 '--target', 'thumbv7em-none-eabi'], bundle / 'consumer', env)
            print(f'{endpoint}: schema package no_std Cortex-M PASS')
        hosted.replay(bundle)
        if args.export:
            shutil.copytree(bundle, args.export)
            print('Exported schema and offline consumer:', args.export)


if __name__ == '__main__':
    main()
