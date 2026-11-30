"""Check the field proof source record; replay the solver only when explicitly requested."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[2]
RECORD = Path('assurance/prime-field/kani-source.sha256')
LEAVES = ('brynja-core', 'brynja-math-prime-field')
HARNESSES = {'exact_canonical_import', 'full_width_sum', 'full_width_difference',
             'one_byte_accumulation', 'exact_scalar_import', 'scalar_reduction_bit_step'}


def workspace_inputs(root):
    manifest = tomllib.loads((root / 'Cargo.toml').read_text())
    workspace = manifest['workspace']
    core = workspace['dependencies']['brynja-core']
    if (not isinstance(core, dict) or core.get('path') != 'crates/brynja-core'
            or set(core) - {'path', 'version', 'features', 'default-features'}):
        raise ValueError('expected the reviewed local workspace binding for brynja-core')
    # Preserve workspace inheritance, resolver, profiles and root overrides.
    # The locked closure below does not admit any other inherited dependency.
    workspace['dependencies'] = {
        name: spec for name, spec in workspace['dependencies'].items()
        if (spec.get('package', name) if isinstance(spec, dict) else name) in LEAVES
    }
    lock = tomllib.loads((root / 'Cargo.lock').read_text())
    rows = [r for r in lock.pop('package') if r['name'] in LEAVES]
    if sorted(r['name'] for r in rows) != sorted(LEAVES):
        raise ValueError('missing or ambiguous field/core lockfile entry')
    for row in rows:
        deps = ['brynja-core'] if row['name'] == LEAVES[-1] else []
        if row.get('dependencies', []) != deps or 'source' in row or 'checksum' in row:
            raise ValueError('the locked field graph is not the two reviewed path packages')
    lock['package'] = sorted(rows, key=lambda r: r['name'])
    return json.dumps([manifest, lock], sort_keys=True, separators=(',', ':')).encode()


def check_resolved_graph(root):
    # A changed leaf manifest can use a direct path instead of inheriting the
    # workspace edge. Do not issue a fresh digest for code we did not hash.
    data = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--offline', '--format-version', '1'],
        cwd=root, text=True))
    ids = {}
    for name in LEAVES:
        path = (root / 'crates' / name / 'Cargo.toml').resolve()
        matches = [p['id'] for p in data['packages'] if p['name'] == name
                   and p['source'] is None and Path(p['manifest_path']) == path]
        if len(matches) != 1:
            raise ValueError('expected each reviewed local manifest exactly once')
        ids[name] = matches[0]
    edges = {n['id']: n['dependencies'] for n in data['resolve']['nodes']}
    if edges.get(ids[LEAVES[0]]) != [] or edges.get(ids[LEAVES[1]]) != [ids[LEAVES[0]]]:
        raise ValueError('Cargo resolved a dependency outside the reviewed field graph')


def fingerprint(root):
    files = [root / 'rust-toolchain.toml']
    for name in ('config', 'config.toml'):
        config = root / '.cargo' / name
        if config.exists():
            if 'include' in tomllib.loads(config.read_text()):
                raise ValueError('review included Cargo configuration before accepting field proofs')
            files.append(config)
    for name in LEAVES:
        leaf = root / 'crates' / name
        files.extend([leaf / 'Cargo.toml', leaf / 'src/lib.rs'])
        files.extend(p for p in (leaf / 'src').rglob('*') if p.is_file())
        if (leaf / 'build.rs').exists():
            files.append(leaf / 'build.rs')
    digest = sha256(b'prime-field-workspace-v2\0' + sha256(workspace_inputs(root)).digest())
    for path in sorted(set(files)):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0')
        digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def check_record(root):
    if (root / RECORD).read_text() != fingerprint(root) + '\n':
        raise ValueError('field proof inputs changed; replay and review the Kani source record')
    check_resolved_graph(root)


def check_transcript(output):
    count = len(HARNESSES)
    names = re.findall(r'^Checking harness proofs::(\w+)\.\.\.$', output, re.M)
    if (len(names) != len(HARNESSES) or set(names) != HARNESSES
            or 'Kani Rust Verifier 0.68.0 (cargo plugin)' not in output.splitlines()
            or not re.search(r'^CBMC 6\.11\.0(?:$| )', output, re.M)
            or output.splitlines().count('VERIFICATION:- SUCCESSFUL') != len(HARNESSES)
            or output.rstrip().splitlines()[-1:] !=
            [f'Complete - {count} successfully verified harnesses, 0 failures, {count} total.']):
        raise ValueError('expected all named field and scalar proofs on the reviewed solver versions')


def replay(root):
    before = fingerprint(root)
    check_resolved_graph(root)
    run = subprocess.run(['cargo', 'kani', '-p', LEAVES[-1], '--output-format', 'regular'],
                         cwd=root, check=True, text=True, stderr=subprocess.STDOUT,
                         stdout=subprocess.PIPE)
    check_transcript(run.stdout)
    if fingerprint(root) != before:
        raise ValueError('field proof inputs changed during replay')
    print(f'All {len(HARNESSES)} field and scalar proofs passed. Reviewed source digest:', before)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', action='store_true')
    if parser.parse_args().replay:
        replay(ROOT)
    else:
        check_record(ROOT)
        print('Field proof source matches the recorded replay (Kani not rerun).')
