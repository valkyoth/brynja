"""Reproduce public 25519 field and scalar fixtures using Python integers."""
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
        # Construct rather than extract roots: a^2 has exactly one even root,
        # and 2*a^2 is a nonsquare for nonzero a (p = 5 mod 8).
        even_root = p - a if a % 2 else a
        nonsquare = 2*a*a % p if a else 2
        assert pow(nonsquare, (p-1)//2, p) == p-1
        yield ' '.join([*(x.to_bytes(n, 'little').hex() for x, n in result), inverse,
                        even_root.to_bytes(32, 'little').hex(), nonsquare.to_bytes(32, 'little').hex()])


def scalars():
    order = 2**252 + 27742317777372353535851937790883648493
    largest = 2**512 - 1
    cases = [0, 1, 2**252, 2**255, 2**256 - 1, 2**256, 2**511, largest]
    for q in (1, 2, 2**127, largest // order):
        cases.extend(q * order + d for d in (-1, 0, 1))
    for i in range(24):
        raw = hashlib.shake_256(f'Brynja/Scalar25519/{i}'.encode('ascii')).digest(64)
        cases.append(int.from_bytes(raw, 'little'))
    for n in cases:
        yield f"{n.to_bytes(64, 'little').hex()} {(n % order).to_bytes(32, 'little').hex()}"


if __name__ == '__main__':
    def encoded(rows):
        return ('\n'.join(rows) + '\n').encode('ascii')

    if sys.argv[1:] == ['--check']:
        directory = Path(__file__).resolve().parents[2] / 'crates/brynja-math-prime-field/tests/data'
        for name, rows in [('fp25519', corpus()), ('scalar25519', scalars())]:
            data = encoded(rows)
            if (directory / (name + '.txt')).read_bytes() != data:
                sys.exit(f'{name} fixture differs from Python integer arithmetic')
            print(f'{len(data.splitlines())} {name} rows match the independent oracle.')
    elif sys.argv[1:] == ['--scalar']:
        sys.stdout.buffer.write(encoded(scalars()))
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(encoded(corpus()))
    else:
        sys.exit('usage: prime_field_vectors.py [--check | --scalar]')
