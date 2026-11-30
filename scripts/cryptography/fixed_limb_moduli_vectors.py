"""Reproduce public fixed-limb exponentiation fixtures with Python's integer pow."""
import hashlib
from pathlib import Path
import sys


def rows():
    for width in (2048, 3072, 4096):
        for case in ('composite', 'below-top', 'below-byte', 'short33', 'max-zero', 'max-one'):
            def bits(label, count):
                domain = f'Brynja/v0.32.2/moduli/{width}/{case}/{label}'.encode('ascii')
                raw = hashlib.shake_256(domain).digest((count + 7) // 8)
                return int.from_bytes(raw, 'big') & ((1 << count) - 1)

            if case == 'composite':
                # Both half-width odd factors start with 11, so their product
                # occupies the full width. Neither factor needs to be prime.
                half = width // 2
                high = 3 << (half - 2)
                modulus = (high | bits('p', half) | 1) * (high | bits('q', half) | 1)
            elif case.startswith('max-'):
                modulus = (1 << width) - 1
            else:
                size = {'below-top': width - 1, 'below-byte': width - 8, 'short33': 33}[case]
                modulus = (1 << (size - 1)) | bits('m', size) | 1

            base = bits('base', width) % modulus
            exponent = bits('wide', width)
            short = bits('short', 32)
            if case.startswith('max-'):
                base, exponent = modulus - 1, int(case == 'max-one')
                short = exponent
            elif case == 'short33':
                exponent = short = (1 << 32) - 1
            nums = modulus, base, exponent, pow(base, exponent, modulus), short, pow(base, short, modulus)
            yield ' '.join([str(width), case, *(format(n, 'x') for n in nums)])


if __name__ == '__main__':
    data = ('\n'.join(rows()) + '\n').encode('ascii')
    if sys.argv[1:] == ['--check']:
        fixture = Path(__file__).resolve().parents[2] / 'crates/brynja-math-fixed/tests/data/moduli.txt'
        if data != fixture.read_bytes():
            sys.exit('fixed-limb modulus vectors differ from the Python oracle')
        print('18 fixed-limb modulus vectors match the Python oracle.')
    elif not sys.argv[1:]:
        sys.stdout.buffer.write(data)
    else:
        sys.exit('usage: fixed_limb_moduli_vectors.py [--check]')
