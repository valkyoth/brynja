"""Build public and guarded CER consumers solely from offline archives."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import tarfile

import cer_matrix as matrix

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'assurance/cer-foundation/consumer'


def prepare(root, helpers, env):
    names = (matrix.CORE, matrix.SHARED, *matrix.LEAVES)
    versions = helpers['package_archives'](root, names, matrix.ENDPOINTS[-1], env)
    consumer = root / 'cer-consumer'
    shutil.copytree(FIXTURE / 'src', consumer / 'src')
    shutil.copyfile(FIXTURE / 'Cargo.toml', consumer / 'Cargo.toml')
    (consumer / 'vendor').mkdir()
    with (consumer / 'Cargo.toml').open('a') as manifest:
        manifest.write('\n[patch.crates-io]\n')
        for name in names:
            (root / 'unpacked' / f'{name}-{versions[name]}').rename(consumer / 'vendor' / name)
            manifest.write(f'{name} = {{ path = "vendor/{name}" }}\n')
    (consumer / 'tests').mkdir()
    for test in (consumer / 'vendor/brynja-encoding-cer/tests').glob('*.rs'):
        shutil.copyfile(test, consumer / 'tests' / ('cer_' + test.name))
    helpers['run'](['cargo', '+' + matrix.ENDPOINTS[0], 'generate-lockfile', '--offline'], consumer, env)
    return consumer


def quick_start(consumer, run, env):
    """Run the packaged README with just CER + shared ASN.1, never the sibling codecs."""
    root = consumer.parent / 'quick-start'
    (root / 'src').mkdir(parents=True)
    (root / 'Cargo.toml').write_text(
        '[workspace]\n[package]\nname="cer-readme"\nversion="0.0.0"\nedition="2024"\npublish=false\n'
        '[dependencies]\nbrynja-encoding-cer={version="=0.1.0",default-features=false}\n'
        '[patch.crates-io]\n'
        'brynja-encoding-cer={path="../cer-consumer/vendor/brynja-encoding-cer"}\n'
        'brynja-encoding-asn1={path="../cer-consumer/vendor/brynja-encoding-asn1"}\n')
    readme = (consumer / 'vendor/brynja-encoding-cer/README.md').read_text()
    (root / 'src/lib.rs').write_text(''.join(f'//! {line}\n' for line in readme.splitlines()))
    run(['cargo', '+' + matrix.ENDPOINTS[0], 'generate-lockfile', '--offline'], root, env)
    return root


def endpoints(consumer, helpers, base_env):
    run = helpers['run']
    flags = ['--offline', '--locked']
    readme = quick_start(consumer, run, base_env)
    for version in matrix.ENDPOINTS:
        # A compiler-specific directory keeps rustdoc from picking a stale rlib.
        target = Path(base_env['CARGO_TARGET_DIR']) / version
        env = dict(base_env, CARGO_TARGET_DIR=str(target))
        cargo = ['cargo', '+' + version]
        for guarded in (False, True):
            selected = [*flags, '--features', 'secret-output'] if guarded else flags
            suites = matrix.TESTS if guarded else matrix.PUBLIC
            info = run([*cargo, 'metadata', '--format-version=1', *selected], consumer, env)
            matrix.graph(json.loads(info.stdout), consumer, guarded)
            run([*cargo, 'check', *selected, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            for profile in ([], ['--release']):
                result = run([*cargo, 'test', *selected, *profile, '--tests'], consumer, env)
                matrix.passed(suites, result.stdout)
            total = sum(matrix.SUITES[suite] for suite in suites)
            print(f'CER {version}: guarded={guarded}, offline graph, Cortex-M, '
                  f'{total} debug and optimized tests PASS', flush=True)
        doc = run([*cargo, 'test', *flags, '--doc'], readme, env)
        if 'test result: ok. 2 passed; 0 failed; 0 ignored;' not in doc.stdout:
            raise ValueError('missing or incomplete CER quick start')
        print(f'CER {version}: README examples PASS', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, metavar='NEW_TAR', help='export verified offline hosted inputs')
    args = parser.parse_args()
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        env = helpers['isolated_env'](root)
        consumer = prepare(root, helpers, env)
        endpoints(consumer, helpers, env)
        if args.export:
            with tarfile.open(args.export, 'x:') as archive:
                for name in ('Cargo.toml', 'Cargo.lock', 'src', 'tests', 'vendor'):
                    archive.add(consumer / name, arcname=name)
                for name in ('der_hosted.py', 'cer_matrix.py'):
                    archive.add(Path(__file__).with_name(name), arcname=name)


if __name__ == '__main__':
    main()
