"""Reproduce the public little-endian Fp25519 fixtures using Python integers."""
import hashlib
from pathlib import Path
import sys


def corpus():
    p = (1 << 255) - 19
    cases = [(0, 0, 0), (0, 1, p - 1), (1, p - 1, p), (p - 1, p - 1, p + 1),
             (p - 2, p - 1, p * p), (1 << 248, (1 << 248) - 1, (1 << 512) - 1)]
    for i in range(24):
        raw = hashlib.shake_256(f'Brynja/Fp25519/{i}'.encode('ascii')).digest(128)
        cases.append((int.from_bytes(raw[:32], 'little') % p,
                      int.from_bytes(raw[32:64], 'little') % p,
                      int.from_bytes(raw[64:], 'little')))
    for a, b, wide in cases:
        result = ((a, 32), (b, 32), (wide, 64), ((a+b) % p, 32), ((a-b) % p, 32),
                  (a*b % p, 32), (a*a % p, 32), (wide % p, 32))
        inverse = pow(a, -1, p).to_bytes(32, 'little').hex() if a else '-'
        yield ' '.join([*(x.to_bytes(n, 'little').hex() for x, n in result), inverse])


if __name__ == '__main__':
    data = ('\n'.join(corpus()) + '\n').encode('ascii')
    if sys.argv[1:] == ['--check']:
        fixture = Path(__file__).resolve().parents[2] / 'crates/brynja-math-prime-field/tests/data/fp25519.txt'
        if fixture.read_bytes() != data:
            sys.exit('Fp25519 fixture differs from Python integer arithmetic')
        print('30 Fp25519 rows match the independent oracle.')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(data)
    else:
        sys.exit('usage: prime_field_vectors.py [--check]')
