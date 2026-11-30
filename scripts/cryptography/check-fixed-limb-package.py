"""Run an external no_std consumer against the unpacked, unpublished Cargo archives."""
import json
import os
from pathlib import Path
import runpy
import shutil
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ('brynja-math-fixed', 'brynja-core')
ENDPOINTS = ('1.90.0', '1.100.0')


def require_archive_graph(info, manifests):
    packages = info['packages']
    if (len(packages) != len(manifests) or {p['name'] for p in packages} != manifests.keys()
            or any(p['source'] is not None or Path(p['manifest_path']).resolve() != manifests[p['name']]
                   for p in packages)):
        raise ValueError('consumer did not resolve exclusively to the fixture and the two archives')


def main():
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    run = helpers['run']
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        env = helpers['isolated_env'](root)
        # Packaging the real workspace needs its offline index metadata even for
        # unrelated members. The downstream build gets a fresh, empty Cargo home.
        packing = dict(env, CARGO_HOME=os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')))
        crates = root / 'target/package'
        run(['cargo', '+' + ENDPOINTS[-1], 'package', '--locked', '--offline', '--allow-dirty',
             '--no-verify', '-p', PACKAGES[0], '-p', PACKAGES[1]], ROOT, packing)
        consumer = root / 'consumer'
        shutil.copytree(ROOT / 'assurance/fixed-limb/consumer/src', consumer / 'src')
        shutil.copyfile(ROOT / 'assurance/fixed-limb/consumer/Cargo.toml', consumer / 'Cargo.toml')
        manifests = {'fixed-limb-consumer': consumer / 'Cargo.toml'}
        patches = []
        for name in PACKAGES:
            version = tomllib.loads((ROOT / 'crates' / name / 'Cargo.toml').read_text())['package']['version']
            prefix = f'{name}-{version}'
            helpers['unpack'](crates / (prefix + '.crate'), root / 'unpacked', prefix)
            path = root / 'unpacked' / prefix
            manifests[name] = path / 'Cargo.toml'
            patches.extend(['--config', f'patch.crates-io.{name}.path=' + json.dumps(str(path))])
        # Take the cross-width expectations and tests from the archive, not from the checkout.
        archived = manifests[PACKAGES[0]].parent / 'tests'
        (consumer / 'tests/data').mkdir(parents=True)
        for name in ('exponent.rs', 'data/public-powers.hex', 'rsa_bounds.rs', 'secret_power.rs',
                     'moduli.rs', 'data/moduli.txt'):
            shutil.copyfile(archived / name, consumer / 'tests' / name)
        flags = ['--offline', '--locked']
        for version in ENDPOINTS:
            cargo = ['cargo', '+' + version, *patches]
            if not (consumer / 'Cargo.lock').exists():
                run(cargo + ['generate-lockfile', '--offline'], consumer, env)
            info = json.loads(run(cargo + ['metadata', '--format-version=1', *flags], consumer, env).stdout)
            require_archive_graph(info, manifests)
            secret = ['--features', 'secret-exponent']
            for opts, count in [(['--lib'], 1), (['--test', 'exponent'], 3), (['--test', 'rsa_bounds'], 3),
                                (['--test', 'secret_power', *secret], 3), (['--test', 'moduli', *secret], 3)]:
                result = run(cargo + ['test', '--release', *flags, *opts], consumer, env)
                if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError(f'unexpected external test count: {opts}')
            run(cargo + ['check', '--lib', '--target', 'thumbv7em-none-eabi', *flags], consumer, env)
            probe = consumer / 'src/bin/probe.rs'
            probe.parent.mkdir(exist_ok=True)
            probe.write_text('use brynja_math_fixed::{Montgomery2048, Residue2048};\n'
                             'fn call(m: &Montgomery2048, b: &Residue2048, e: &[u8], o: &mut [u8]) '
                             '{ let _ = m.pow_secret_be(b, e, o); }\nfn main() {}\n')
            cmd = cargo + ['check', '--bin', 'probe', *flags]
            denied = helpers['cargo_result'](cmd + ['--message-format=json'], consumer, env, timeout=90)
            if not helpers['diagnostic_matches'](denied, 'E0599'):
                raise ValueError('default package must not expose secret exponentiation')
            run(cmd + secret, consumer, env)
            probe.unlink()
            print(f'Fixed-limb archive consumer {version}: 13 host tests, feature controls, Cortex-M compile: PASS')


if __name__ == '__main__':
    main()
