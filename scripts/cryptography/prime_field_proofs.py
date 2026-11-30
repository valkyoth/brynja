"""Check the field proof source record; replay the solver only when explicitly requested."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
RECORD = Path('assurance/prime-field/kani-source.sha256')
LEAVES = ('brynja-core', 'brynja-math-prime-field')
HARNESSES = {'exact_canonical_import', 'full_width_sum', 'full_width_difference',
             'one_byte_accumulation'}


def fingerprint(root):
    files = []
    for name in LEAVES:
        leaf = root / 'crates' / name
        files.extend([leaf / 'Cargo.toml', leaf / 'src/lib.rs'])
        files.extend(p for p in (leaf / 'src').rglob('*') if p.is_file())
        if (leaf / 'build.rs').exists():
            files.append(leaf / 'build.rs')
    digest = sha256()
    for path in sorted(set(files)):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0')
        digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def check_record(root):
    if (root / RECORD).read_text() != fingerprint(root) + '\n':
        raise ValueError('field proof inputs changed; replay and review the Kani source record')


def check_transcript(output):
    names = re.findall(r'^Checking harness proofs::(\w+)\.\.\.$', output, re.M)
    if (len(names) != len(HARNESSES) or set(names) != HARNESSES
            or 'Kani Rust Verifier 0.68.0 (cargo plugin)' not in output.splitlines()
            or not re.search(r'^CBMC 6\.11\.0(?:$| )', output, re.M)
            or output.splitlines().count('VERIFICATION:- SUCCESSFUL') != len(HARNESSES)
            or output.rstrip().splitlines()[-1:] !=
            ['Complete - 4 successfully verified harnesses, 0 failures, 4 total.']):
        raise ValueError('expected all four named field proofs on the reviewed solver versions')


def replay(root):
    before = fingerprint(root)
    run = subprocess.run(['cargo', 'kani', '-p', LEAVES[-1], '--output-format', 'regular'],
                         cwd=root, check=True, text=True, stderr=subprocess.STDOUT,
                         stdout=subprocess.PIPE)
    check_transcript(run.stdout)
    if fingerprint(root) != before:
        raise ValueError('field proof inputs changed during replay')
    print('All four field proofs passed. Reviewed source digest:', before)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', action='store_true')
    if parser.parse_args().replay:
        replay(ROOT)
    else:
        check_record(ROOT)
        print('Field proof source matches the recorded replay (Kani not rerun).')
