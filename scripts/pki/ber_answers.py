"""Independent X.690 §8 construction of the public BER consumer answers.

This is a finite fixture model, not an ASN.1 parser. It has no production
codec dependency. No private inputs are logged, even on guarded routes.
"""
from collections import Counter
import re


def frame(tag, body, *, indefinite=False):
    """Short-form fixtures only. 'tag' is the complete identifier octet(s)."""
    if len(body) >= 128:
        raise ValueError('example no longer uses a short-form length')
    identifier = bytes([tag]) if isinstance(tag, int) else tag
    if indefinite:
        return identifier + b'\x80' + body + bytes(2)
    return identifier + bytes([len(body)]) + body


# Single-character examples from each initial graphic set; no agreement.
TEXT = {
    7: 'Id', 12: 'π', 18: '1 0', 19: 'A+', 20: 'T', 21: 'V', 22: '@', 25: 'G',
    26: '~', 27: 'S', 28: 'π', 30: 'π',
}
LEXICAL = {
    23: '2402291530+0130', 24: '20240229153045,120Z', 14: 'P2W',
    31: '2024-02-29', 32: '15:30:45', 33: '2024-02-29T15:30:45',
    34: 'P2DT3M', 35: '/ISO/3', 36: '3/6',
}


def integer(n):
    size = ((n if n >= 0 else ~n).bit_length() + 8) // 8
    return frame(2, n.to_bytes(size, 'big', signed=True))


def group(n):
    digits = [n % 128]
    while n >= 128:
        n //= 128
        digits.insert(0, 128 + n % 128)
    return bytes(digits)


def primitives():
    # §§8.2–8, 8.19–23, 8.25–26. Binary REAL is -3 * 2^2 * 8^-1.
    yield frame(1, b'\xff')
    yield integer(-129)
    yield frame(10, (128).to_bytes(2, 'big', signed=True))
    yield frame(9, bytes([128 | 64 | 16 | (2 << 2), 255, 3]))
    yield frame(5, b'')
    yield frame(6, group(40 * 2 + 100) + group(16384))
    yield frame(13, group(100) + group(16384))
    yield frame(3, bytes([5, 0x81, 0xa0]))
    yield frame(0x23, frame(3, b'\0\x81') + frame(3, b'\x05\xbf'), indefinite=True)
    yield frame(4, b'A\0B')
    yield frame(0x24, frame(4, b'A') + frame(0x24, frame(4, b'\0B')), indefinite=True)
    for tag, text in TEXT.items():
        data = text.encode({28: 'utf-32-be', 30: 'utf-16-be'}.get(tag, 'ascii' if tag != 12 else 'utf8'))
        yield frame(tag, data)
        yield frame(32 | tag, frame(4, data[:1]) + frame(4, data[1:]), indefinite=True)
    for tag, text in LEXICAL.items():
        if tag in (31, 32, 33):
            text = re.sub('[-:T]', '', text)
        if tag == 34:
            text = text.removeprefix('P')
        yield frame(tag if tag < 31 else b'\x1f' + group(tag), text.encode('utf8'))


def structures():
    # §§8.9–18, 8.24. Test both a named field and an alternative using
    # the same implicit [128] and explicit [1] tags; multiplicity matters.
    number = integer(-2)
    flag = frame(1, b'\x01')
    for outer in (0x30, 0x31):
        yield frame(outer, number + flag if outer == 0x30 else flag + number, indefinite=True)
        yield frame(outer, number)
        yield frame(outer, b''.join(map(integer, (-2, 3, -2))))
    for _ in range(2):
        yield frame(b'\x9f' + group(128), b'\xfe')
        yield frame(0xa1, frame(5, b''), indefinite=True)
        yield frame(0x83, b'\xff')  # unknown arm / opaque, syntax only
    oid = frame(6, group(40 + 3))
    yield frame(0x30, oid + number)
    yield frame(0x28, oid + frame(0xa0, number))
    yield frame(0x28, integer(7) + frame(0x81, b'XY'), indefinite=True)
    for outer in (0x2b, 0x3d):
        yield frame(outer, frame(0xa0, frame(0x85, b'')) + frame(0x82, b'XY'))


def verify(output):
    expected = Counter((*primitives(), *structures()))
    actual = Counter()
    for line in output.splitlines():
        if line.startswith('BER-WIRE'):
            if not re.fullmatch(r'BER-WIRE \[[0-9a-f]{2}(?:, [0-9a-f]{2})+\]', line):
                raise ValueError('malformed public BER transcript')
            actual[bytes.fromhex(line[10:-1].replace(', ', ''))] += 1
    if actual != expected:
        raise ValueError(f'BER example mismatch: missing={expected - actual}, extra={actual - expected}')
    return actual
