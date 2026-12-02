"""Replay the v0.20/v0.21 corpora unchanged against the packaged compatibility API."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cryptography'))
from math_archive import ENDPOINTS, ROOT, archived_math, require_archive_graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, metavar='NEW_TAR', help='export this verified offline consumer for hosted tests')
    destination = parser.parse_args().export
    leaf = 'brynja-pki'
    fixture = ROOT / 'assurance/der-foundation/consumer'
    direct = 'brynja-encoding-der'
    with archived_math(leaf, fixture, 'der-foundation-consumer', companion=direct) as (helpers, consumer, env, patches, manifests):
        run = helpers['run']
        tests = consumer / 'tests'
        tests.mkdir()
        # PKI has historically excluded its integration tests from its archive.
        # Only the test inputs come from the checkout, never the implementations.
        for suite in ('asn1.rs', 'der_reader.rs'):
            shutil.copyfile(ROOT / 'crates' / leaf / 'tests' / suite, tests / suite)
            # Use the exact same corpus source, changing only the crate binding.
            source = (tests / suite).read_text()
            imports = source.index('use brynja_pki::')
            (tests / ('direct_' + suite)).write_text(
                source[:imports] + 'use brynja_encoding_der as brynja_pki;\n' + source[imports:])
        run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], consumer, env)
        for version in ENDPOINTS:
            cargo = ['cargo', '+' + version, *patches]
            flags = ['--locked', '--offline']
            info = run(cargo + ['metadata', '--format-version=1', *flags], consumer, env)
            graph = json.loads(info.stdout)
            require_archive_graph(graph, manifests)
            packages = {p['name']: p for p in graph['packages']}
            if packages[direct]['dependencies'] or [d['name'] for d in packages[leaf]['dependencies']] != [direct]:
                raise ValueError('DER leaf must be dependency-free and PKI must depend only on DER')
            for target, count in ((['--lib'], 6), (['--test', 'der_reader'], 14), (['--test', 'asn1'], 9),
                                  (['--test', 'direct_der_reader'], 14), (['--test', 'direct_asn1'], 9)):
                result = run(cargo + ['test', *flags, '--release', *target], consumer, env)
                if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError(f'missing packaged DER result: {version} {target}')
            run(cargo + ['check', *flags, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            print(f'DER archives {version}: framing 14 + values 9 per route, consumer boundaries 6; Cortex-M type identity PASS')
        if destination is not None:
            # Use paths relative to this external manifest, never back into the checkout.
            with (consumer / 'Cargo.toml').open('a') as manifest:
                manifest.write('\n[patch.crates-io]\n')
                for name in (leaf, direct):
                    manifest.write(f'{name} = {{ path = "vendor/{name}" }}\n')
            with tarfile.open(destination, 'x:') as archive:
                for item in ('Cargo.toml', 'Cargo.lock', 'src', 'tests'):
                    archive.add(consumer / item, arcname=item)
                for name in (leaf, direct):
                    archive.add(manifests[name].parent, arcname=f'vendor/{name}')
                archive.add(Path(__file__).with_name('der_hosted.py'), arcname='der_hosted.py')


if __name__ == '__main__':
    main()
