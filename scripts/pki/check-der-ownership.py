"""Require the named DER ownership tests in each release fixture configuration."""
import argparse
from pathlib import Path
import subprocess

from der_progress import require_passes


ROOT = Path(__file__).resolve().parents[2]
CORE = 'tests::probe_clears_on_success_and_failure'
ADAPTER = 'tests::explicit_adapter_handoff_preserves_independent_ownership'


def verify(output, adapter):
    expected = {CORE, ADAPTER} if adapter else {CORE}
    lines = output.splitlines()
    require_passes(expected, lines)
    summary = (f'test result: ok. {len(expected)} passed; 0 failed; 0 ignored; '
               '0 measured; 0 filtered out;')
    if (sum(line.startswith(summary) for line in lines) != 1
            or sum(line.startswith('test ') and line.endswith(' ... ok') for line in lines) != len(expected)):
        raise ValueError('unexpected DER ownership test count or summary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--features', choices=['adapter'])
    args = parser.parse_args()
    command = ['cargo', 'test', '--locked', '--offline', '--release', '--manifest-path',
               'assurance/der-foundation/ownership/Cargo.toml']
    if args.features:
        command.extend(['--features', args.features])
    result = subprocess.run(command + ['--', '--color', 'never'], cwd=ROOT, text=True, stdout=subprocess.PIPE)
    print(result.stdout, end='')
    result.check_returncode()
    verify(result.stdout, args.features == 'adapter')


if __name__ == '__main__':
    main()
