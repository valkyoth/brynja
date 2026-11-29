"""Replay a staged RFC 8439 bundle in x64 Windows. No Rust installation needed."""
import argparse
import hashlib
from pathlib import Path
import platform
import re
import subprocess

TARGET = 'x86_64-pc-windows-msvc'
ROUTES = ('leaves', 'brynja-crypto', 'brynja')
VERSIONS = ('1.90.0', '1.100.0')


def cells(mode):
    if mode not in ('portable', 'x86'):
        raise ValueError('unsupported Windows mode')
    for route in ROUTES:
        for rust in VERSIONS:
            names = {'rfc_0', 'rfc_1'}
            if mode == 'x86':
                names.add('long_record')
                if route == 'leaves':
                    names.add('standalone_native')
            yield route, rust, f'{route}-{rust}-{mode}.exe', names


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'not a regular executable: {path.name}')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_output(stdout, names):
    lines = stdout.splitlines()
    ran = [s for s in lines if s.startswith('test ') and not s.startswith('test result:')]
    summary = f'test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    if (sorted(ran) != sorted(f'test {name} ... ok' for name in names)
            or sum(line.startswith(summary) for line in lines) != 1):
        raise ValueError('wrong test names, outcomes or execution count')


def manifest(directory, mode):
    lines = (directory / 'SHA256SUMS').read_text(encoding='ascii').splitlines()
    expected = {name for _, _, name, _ in cells(mode)}
    hashes = {}
    for line in lines:
        signature, name = line.split()
        if name not in expected or name in hashes or not re.fullmatch('[0-9a-f]{64}', signature):
            raise ValueError('unexpected manifest entry')
        hashes[name] = signature
    if set(hashes) != expected or any(digest(directory / n) != h for n, h in hashes.items()):
        raise ValueError('missing or changed executable')
    return hashes


def replay(directory, mode):
    if (platform.system(), platform.machine()) != ('Windows', 'AMD64'):
        raise ValueError('execute in x64 Windows; cross-compilation is not a replay')
    directory = directory.resolve(strict=True)
    hashes = manifest(directory, mode)
    for route, rust, name, names in cells(mode):
        exe = directory / name
        if digest(exe) != hashes[name]:
            raise ValueError('executable changed before run')
        result = subprocess.run([exe, '--test-threads=1'], capture_output=True, text=True,
                                timeout=90, check=True)
        verify_output(result.stdout, names)
        if digest(exe) != hashes[name]:
            raise ValueError('executable changed during run')
        print(f'{TARGET}\t{mode}\t{route}\t{rust}\t{len(names)}\t{hashes[name]}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('portable', 'x86'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    replay(args.directory, args.mode)
