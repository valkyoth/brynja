"""Replay the v0.20/v0.21 corpora unchanged against the packaged compatibility API."""
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cryptography'))
from math_archive import ENDPOINTS, ROOT, archived_math, require_archive_graph


def main():
    leaf = 'brynja-pki'
    fixture = ROOT / 'assurance/der-foundation/consumer'
    with archived_math(leaf, fixture, 'der-foundation-consumer') as (helpers, consumer, env, patches, manifests):
        run = helpers['run']
        tests = consumer / 'tests'
        tests.mkdir()
        # PKI has historically excluded its integration tests from its archive.
        # Only the test inputs come from the checkout, never the implementations.
        for suite in ('asn1.rs', 'der_reader.rs'):
            shutil.copyfile(ROOT / 'crates' / leaf / 'tests' / suite, tests / suite)
        run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], consumer, env)
        for version in ENDPOINTS:
            cargo = ['cargo', '+' + version, *patches]
            flags = ['--locked', '--offline']
            info = run(cargo + ['metadata', '--format-version=1', *flags], consumer, env)
            require_archive_graph(json.loads(info.stdout), manifests)
            for target, count in ((['--lib'], 2), (['--test', 'der_reader'], 14), (['--test', 'asn1'], 9)):
                result = run(cargo + ['test', *flags, '--release', *target], consumer, env)
                if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError(f'missing packaged DER result: {version} {target}')
            run(cargo + ['check', *flags, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            print(f'DER compatibility archive {version}: framing 14, values 9, coverage boundaries 2; Cortex-M build PASS')


if __name__ == '__main__':
    main()
