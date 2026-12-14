"""Offline replay of the exported public ASN.1 model tests; no remote access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ENDPOINTS = ('1.90.0', '1.100.1')
PACKAGE = 'brynja-encoding-asn1-schema'
ARM = 'aarch64-unknown-linux-musl'
RV = 'riscv64gc-unknown-linux-gnu'
WIN = 'x86_64-pc-windows-msvc'
CASES = {
    'cases::builtins::universal_assignments_and_distinct_identities',
    'cases::links::every_import_and_local_reference_is_checked_even_if_unused',
    'cases::links::exact_cost_and_one_short_failures_allow_immediate_reuse',
    'cases::links::imported_choice_keeps_its_own_environment_and_stable_keys',
    'cases::links::local_names_and_reference_grammar',
    'cases::recursion::all_729_three_node_grammars_agree_with_finite_derivations',
    'cases::recursion::mutual_recursion_across_modules_has_a_finite_exit',
    'cases::recursion::reference_cycles_and_required_cycles_are_distinct',
    'cases::tags::deeply_nested_choices_use_caller_slots_and_fail_on_short_work',
    'cases::tags::nested_choice_checks_all_pairs_and_open_types',
    'cases::tags::prefix_mode_and_untagged_exceptions',
    'cases::tags::referenced_tags_do_not_inhibit_automatic_assignment',
    'cases::tags::sequence_ambiguity_window_ends_at_first_required_component',
    'cases::tags::written_tags_inhibit_automatic_assignment_for_the_whole_list',
}


def configure(target, env):
    if target == ARM:
        env['CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER'] = 'rust-lld'
    elif target == RV:
        linker = shutil.which('riscv64-linux-gnu-gcc') or shutil.which('riscv64-suse-linux-gcc')
        if not linker:
            raise ValueError('RV64 GNU linker required')
        env.update(CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=linker, RUSTFLAGS='-C target-feature=+crt-static')
    elif target == WIN:
        sdk = Path.home() / '.cache/cargo-xwin'
        env['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'] = str(sdk / 'lld-link')
        env['RUSTFLAGS'] = ' '.join('-Lnative=' + str(sdk / 'xwin' / part / 'x86_64')
                                    for part in ('crt/lib', 'sdk/lib/ucrt', 'sdk/lib/um'))


def verify(output):
    lines = output.splitlines()
    reports = [line for line in lines if line.startswith('test result:')]
    results = [line for line in lines if line.startswith('test ') and not line.startswith('test result:')]
    expected = {f'test {name} ... ok' for name in CASES}
    summary = f'test result: ok. {len(CASES)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    if (len(results) != len(expected) or set(results) != expected
            or len(reports) != 1 or not reports[0].startswith(summary)):
        raise ValueError('missing or unexpected schema results: ' + str(set(results) ^ expected))


def graph(root, info):
    expected = {PACKAGE: root / 'schema/Cargo.toml', 'schema-consumer': root / 'consumer/Cargo.toml'}
    packages = info['packages']
    if (len(packages) != len(expected) or {p['name'] for p in packages} != expected.keys()
            or any(p['source'] or Path(p['manifest_path']).resolve() != expected[p['name']] for p in packages)):
        raise ValueError('expected only the consumer and the unpacked schema archive')
    if any(p['publish'] != [] for p in packages):
        raise ValueError('schema model and consumer must be unpublished')
    consumer, = [p for p in packages if p['name'] == 'schema-consumer']
    target, = consumer['targets']
    dep, = consumer['dependencies']
    if (target['name'] != 'model' or target['kind'] != ['test']
            or Path(target['src_path']).resolve() != root / 'schema/tests/model.rs'
            or dep['name'] != PACKAGE or dep['uses_default_features'] or dep['features']
            or dep['optional'] or dep['kind'] is not None or dep['target'] is not None):
        raise ValueError('expected a direct consumer of the packaged schema tests')
    leaf, = [p for p in packages if p['name'] == PACKAGE]
    if leaf['dependencies'] or leaf['features'] != {'default': []}:
        raise ValueError('schema leaf must be dependency-free with no optional routes')


def replay(root, cross=None, stage=None):
    if stage:
        stage.mkdir()
    cwd = root / 'consumer'
    for parent in (cwd, *cwd.parents):
        for name in ('config', 'config.toml'):
            if os.path.lexists(parent / '.cargo' / name):
                raise ValueError('ambient Cargo configuration in schema check')
    with tempfile.TemporaryDirectory(dir=root) as work:
        env = {k: os.environ[k] for k in ('PATH', 'HOME', 'RUSTUP_HOME', 'SYSTEMROOT', 'USERPROFILE', 'TEMP', 'TMP')
               if k in os.environ}
        env.update(CARGO_HOME=work, CARGO_TARGET_DIR=str(Path(work) / 'target'),
                   RUSTUP_AUTO_INSTALL='0', CARGO_NET_OFFLINE='true', LC_ALL='C')
        configure(cross, env)

        def run(*cmd):
            return subprocess.run(cmd, check=True, cwd=cwd, env=env, text=True,
                                  stdout=subprocess.PIPE, timeout=180).stdout

        for version in ENDPOINTS:
            host, = (line[6:] for line in run('rustc', '+' + version, '-vV').splitlines() if line.startswith('host: '))
            target = cross or host
            cargo = ['cargo', '+' + version]
            flags = ['--offline', '--locked']
            graph(root, json.loads(run(*cargo, 'metadata', *flags, '--format-version=1')))
            out = run(*cargo, 'test', *flags, '--release', '--test', 'model', '--no-run',
                      '--target', target, '--message-format=json')
            exe, = (Path(obj['executable']) for obj in map(json.loads, out.splitlines())
                    if obj.get('reason') == 'compiler-artifact' and obj.get('executable')
                    and obj['profile']['test'] and obj['target']['name'] == 'model')
            digest = hashlib.sha256(exe.read_bytes()).hexdigest()
            if stage:
                shutil.copy(exe, stage / ('model-' + version + exe.suffix))
                print(version, target, 'staged only:', digest)
            else:
                verify(run(str(exe), '--test-threads=1'))
                print(version, target, 'PASS', len(CASES), digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=[ARM, RV, WIN])
    parser.add_argument('--stage', type=Path, help='new directory, compile only')
    args = parser.parse_args()
    if bool(args.stage) != bool(args.target):
        parser.error('specify --target and --stage together, or neither to run natively')
    replay(Path(__file__).resolve().parent, args.target, args.stage)
