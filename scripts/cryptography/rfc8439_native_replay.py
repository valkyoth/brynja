"""Replay staged RFC 8439 consumer binaries on their target. No Rust needed."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tempfile

TARGET = 'x86_64-pc-windows-msvc'
ARM = 'aarch64-unknown-linux-musl'
PLATFORMS = {TARGET: ('Windows', 'AMD64', 'x86', '.exe'), ARM: ('Linux', 'aarch64', 'neon', '')}
ROUTES = ('leaves', 'brynja-crypto', 'brynja')
VERSIONS = ('1.90.0', '1.100.0')
MAX_MANIFEST = 64 * 1024
MAX_EXE = 128 * 1024 * 1024
CHUNK = 1024 * 1024


def expected_tests(mode, route):
    names = {'rfc_0', 'rfc_1'}
    if mode != 'portable':
        names.add('long_record')
        if route == 'leaves':
            names.add('standalone_native')
    return names


def cells(mode, target=TARGET):
    _, _, accelerated, suffix = PLATFORMS[target]
    if mode not in ('portable', accelerated):
        raise ValueError('unsupported mode for target')
    for route in ROUTES:
        for rust in VERSIONS:
            yield route, rust, f'{route}-{rust}-{mode}{suffix}', expected_tests(mode, route)


def bounded_read(path, limit, consume):
    """Consume exactly one bounded regular file, without following a link."""
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode) or initial.st_size > limit:
        raise ValueError(f'invalid or oversized file: {path.name}')
    flags = os.O_RDONLY
    for opt in ('O_NOFOLLOW', 'O_NONBLOCK', 'O_BINARY'):
        flags |= getattr(os, opt, 0)
    with os.fdopen(os.open(path, flags), 'rb', buffering=0) as src:
        opened = os.fstat(src.fileno())
        if not os.path.samestat(initial, opened) or opened.st_size != initial.st_size:
            raise ValueError(f'file changed before read: {path.name}')
        remaining = initial.st_size
        while remaining:
            data = src.read(min(CHUNK, remaining))
            if not data:
                raise ValueError(f'file shrank during read: {path.name}')
            consume(data)
            remaining -= len(data)
        if src.read(1) or not os.path.samestat(opened, path.lstat()):
            raise ValueError(f'file changed during read: {path.name}')


def digest(path):
    result = hashlib.sha256()
    bounded_read(path, MAX_EXE, result.update)
    return result.hexdigest()


def stage(src, dest):
    with dest.open('xb') as out:
        bounded_read(src, MAX_EXE, out.write)


def verify_output(stdout, names):
    lines = stdout.splitlines()
    ran = [s for s in lines if s.startswith('test ') and not s.startswith('test result:')]
    summary = f'test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    if (sorted(ran) != sorted(f'test {name} ... ok' for name in names)
            or sum(line.startswith(summary) for line in lines) != 1):
        raise ValueError('wrong test names, outcomes or execution count')


def manifest(directory, mode, *, trusted_digest, target=TARGET):
    path = directory / 'SHA256SUMS'
    if path.is_symlink() or not path.is_file() or not re.fullmatch('[0-9a-f]{64}', trusted_digest):
        raise ValueError('invalid manifest or trusted digest')
    raw = bytearray()
    bounded_read(path, MAX_MANIFEST, raw.extend)
    if hashlib.sha256(raw).hexdigest() != trusted_digest:
        raise ValueError('manifest differs from trusted builder digest')
    lines = raw.decode('ascii').splitlines()
    expected = {name for _, _, name, _ in cells(mode, target)}
    hashes = {}
    for line in lines:
        signature, name = line.split()
        if name not in expected or name in hashes or not re.fullmatch('[0-9a-f]{64}', signature):
            raise ValueError('unexpected manifest entry')
        hashes[name] = signature
    if set(hashes) != expected or any(digest(directory / n) != h for n, h in hashes.items()):
        raise ValueError('missing or changed executable')
    return hashes


def replay(directory, mode, *, trusted_digest, target=TARGET):
    if (platform.system(), platform.machine()) != PLATFORMS[target][:2]:
        raise ValueError('execute on the named target; cross-compilation is not a replay')
    directory = directory.resolve(strict=True)
    hashes = manifest(directory, mode, trusted_digest=trusted_digest, target=target)
    # No code or adjacent DLLs from the transfer directory execute. Validate
    # every private copy before launching even the first process.
    with tempfile.TemporaryDirectory(prefix='brynja-rfc8439-') as tmp:
        private = Path(tmp).resolve()
        for name, signature in hashes.items():
            exe = private / name
            stage(directory / name, exe)
            if digest(exe) != signature:
                raise ValueError('executable changed before run')
            exe.chmod(0o700)
        for route, rust, name, names in cells(mode, target):
            exe = private / name
            result = subprocess.run([exe, '--test-threads=1'], capture_output=True, text=True,
                                    cwd=private, timeout=90, check=True)
            verify_output(result.stdout, names)
            if digest(exe) != hashes[name]:
                raise ValueError('executable changed during run')
            print(f'{target}\t{mode}\t{route}\t{rust}\t{len(names)}\t{hashes[name]}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=PLATFORMS, default=TARGET)
    parser.add_argument('--manifest-sha256', required=True, help='trusted digest from the originating builder, not the bundle')
    parser.add_argument('mode', choices=('portable', 'x86', 'neon'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    replay(args.directory, args.mode, trusted_digest=args.manifest_sha256, target=args.target)
