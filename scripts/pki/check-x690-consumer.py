"""Exercise X.690 imports and compare public wire answers from unpacked crates."""
import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import tarfile

import x690_interop
import x690_matrix as matrix

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'assurance/cer-foundation/acceptance'


def disabled_imports(consumer, helpers, env, cargo):
    """Fail only for the expected missing import, not an unrelated build error."""
    examples = consumer / 'examples'
    examples.mkdir(exist_ok=True)
    for route, path in (
        ('baseline', 'brynja::cer'),
        ('baseline', 'brynja::ber'),
        ('facade', 'brynja::ber'),
        ('direct', 'brynja_encoding_cer::schema::secret'),
        ('facade', 'brynja::cer::schema::secret'),
        ('joint-secret', 'brynja::ber::schema::secret'),
        ('joint-secret', 'brynja_encoding_der::schema::secret'),
    ):
        probe = examples / 'absent.rs'
        with probe.open('x') as out:
            out.write(f'use {path};\nfn main() {{}}\n')
        try:
            result = helpers['cargo_result'](
                [*cargo, 'check', '--offline', '--locked', '--example', 'absent',
                 '--features', route, '--message-format=json'], consumer, env, timeout=120)
            errors = [event['message'] for event in map(json.loads, result.stdout.splitlines())
                      if event['reason'] == 'compiler-message' and event['message']['level'] == 'error']
            if (not result.returncode or len(errors) != 1
                    or (errors[0]['code'] or {}).get('code') != 'E0432'
                    or path not in errors[0]['message']):
                raise ValueError(f'{route}: expected disabled import {path}: {errors}')
        finally:
            probe.unlink()


def guide(consumer, run, env, cargo):
    snippet, = re.findall(r'^```rust\n(.*?)^```$', (ROOT / 'docs/x690.md').read_text(),
                          re.MULTILINE | re.DOTALL)
    if not snippet.startswith('use brynja::cer;\n'):
        raise ValueError('X.690 quick start must use the documented facade import')
    for route, body in [('facade', snippet),
                        ('direct', snippet.replace('use brynja::cer;', 'use brynja_encoding_cer as cer;', 1))]:
        name = f'guide_{route}'
        path = consumer / 'examples' / f'{name}.rs'
        with path.open('x') as out:
            out.write(body)
        try:
            run([*cargo, 'run', '--locked', '--offline', '--features', route, '--example', name], consumer, env)
        finally:
            path.unlink()


def supplement(consumer, run, env, cargo, version):
    """Keep host-only pyasn1 comparisons separate from the exported platform suites."""
    path = consumer / 'examples' / 'cer_interop.rs'
    cases = list(x690_interop.cer_cases())
    arguments = [f'{name}:{wire.hex()}' for name, wire, _ in cases]
    shutil.copyfile(FIXTURE.parent / 'interop.rs', path)
    try:
        for route in ('direct', 'facade'):
            flags = ['--offline', '--locked', '--features', route, '--example', 'cer_interop']
            if version == matrix.ENDPOINTS[-1]:
                run([*cargo, 'clippy', *flags, '--no-deps', '--', '-D', 'warnings'], consumer, env)
            result = run([*cargo, 'run', *flags, '--release', '--', *arguments], consumer, env)
            x690_interop.compare_cer(result.stdout, cases)
            print(f'CER {version} {route}: {len(cases)} supplementary wire comparisons PASS', flush=True)
    finally:
        path.unlink()


def endpoints(consumer, helpers, env):
    run = helpers['run']
    run(['cargo', '+' + matrix.ENDPOINTS[-1], 'fmt', '--check'], consumer, env)
    public = x690_interop.answers(False)
    joint = x690_interop.answers(True)
    for version in matrix.ENDPOINTS:
        cargo = ['cargo', '+' + version]
        disabled_imports(consumer, helpers, env, cargo)
        guide(consumer, run, env, cargo)
        supplement(consumer, run, env, cargo, version)
        print(f'X.690 {version}: disabled imports rejected; direct and facade guide examples PASS', flush=True)
        for route, cases in matrix.ROUTES.items():
            flags = ['--offline', '--locked', '--features', route]
            info = run([*cargo, 'metadata', '--format-version=1', *flags], consumer, env)
            matrix.graph(json.loads(info.stdout), consumer, route)
            if version == matrix.ENDPOINTS[-1]:
                run([*cargo, 'clippy', *flags, '--all-targets', '--no-deps', '--', '-D', 'warnings'],
                    consumer, env)
            run([*cargo, 'check', *flags, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            result = run([*cargo, 'test', *flags, '--release', '--lib', '--', '--show-output'], consumer, env)
            matrix.passed(route, result.stdout)
            references = joint if matrix.JOINT <= cases else public if matrix.PUBLIC <= cases else {}
            count = x690_interop.compare(result.stdout, references)
            print(f'X.690 {version} {route}: archive graph, Cortex-M, {len(cases)} checks, '
                  f'{count} independent public answers PASS', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, metavar='NEW_TAR', help='export verified offline hosted inputs')
    args = parser.parse_args()
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    prepare = runpy.run_path(str(Path(__file__).with_name('check-ber-consumer.py')))['prepare']
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        env = helpers['isolated_env'](root)
        consumer = prepare(root, helpers, env, FIXTURE, 'x690-acceptance')
        endpoints(consumer, helpers, env)
        if args.export:
            with tarfile.open(args.export, 'x:') as archive:
                for name in ('Cargo.toml', 'Cargo.lock', 'src', 'vendor'):
                    archive.add(consumer / name, arcname=name)
                for name in ('der_hosted.py', 'ber_matrix.py', 'x690_matrix.py'):
                    archive.add(Path(__file__).with_name(name), arcname=name)


if __name__ == '__main__':
    main()
