"""Compiler selectors for live checks. Historical evidence keeps explicit versions."""
from pathlib import Path
import re
import tomllib


def exact(value):
    part = r'(?:0|[1-9][0-9]*)'
    if not isinstance(value, str) or not re.fullmatch(fr'{part}\.{part}\.{part}', value):
        raise ValueError(f'expected an exact numeric Rust version, got {value!r}')
    return tuple(map(int, value.split('.')))


def endpoints(root: Path):
    cargo = tomllib.loads((root / 'Cargo.toml').read_text())
    minimum = cargo['workspace']['package']['rust-version']
    if isinstance(minimum, str) and minimum.count('.') == 1:
        minimum += '.0'
    pinned = tomllib.loads((root / 'rust-toolchain.toml').read_text())['toolchain']['channel']
    if exact(minimum) > exact(pinned):
        raise ValueError('pinned compiler is older than the workspace MSRV')
    return minimum, pinned


def compatibility_matrix(root: Path):
    script = (root / 'scripts/ci/check-rust-version-matrix.sh').read_text()
    rows = re.findall(r'^toolchains=\(([^\n()]*)\)$', script, re.M)
    if len(rows) != 1:
        raise ValueError('expected one compatibility matrix declaration')
    compilers = tuple(rows[0].split())
    numbers = [exact(v) for v in compilers]
    minimum, pinned = endpoints(root)
    if (numbers != sorted(set(numbers)) or not compilers or
            compilers[0] != minimum or pinned not in compilers):
        raise ValueError('invalid compiler order or missing workspace endpoint')
    return compilers
