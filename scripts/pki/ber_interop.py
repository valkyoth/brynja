"""Independent, opt-in public BER comparison. No codec library depends on pyasn1."""
from itertools import product
from importlib import metadata
import re
import shutil

from ber_progress import FOLDER


def require_version(installed):
    pin = (FOLDER / 'requirements-interop.txt').read_text(encoding='ascii').strip()
    match = re.fullmatch(r'pyasn1==([0-9]+\.[0-9]+\.[0-9]+) --hash=sha256:[0-9a-f]{64}', pin)
    if not match or installed != match[1]:
        raise ValueError('BER comparison requires the pinned pyasn1 wheel in requirements-interop.txt')


def compare(run, cargo, consumer, env, flags, version):
    require_version(metadata.version('pyasn1'))
    import pyasn1
    require_version(pyasn1.__version__)
    from pyasn1.codec.ber import decoder, encoder
    from pyasn1.type import namedtype, univ

    example = consumer / 'examples' / 'ber_interop.rs'
    example.parent.mkdir(exist_ok=True)
    shutil.copyfile(FOLDER / 'interop.rs', example)
    output = run([*cargo, 'run', *flags, '--release', '--example', 'ber_interop'], consumer, env).stdout
    expected = product((*range(261), 511, 512, 513), (1, 7, 128), (1, 0))
    record = univ.Sequence(componentType=namedtype.NamedTypes(
        namedtype.NamedType('number', univ.Integer()),
        namedtype.NamedType('oid', univ.ObjectIdentifier()),
        namedtype.NamedType('payload', univ.OctetString()),
    ))
    count = 0
    for case, line in zip(expected, output.splitlines(), strict=True):
        n, width, definite = case
        a, b, d, raw = line.split('\t')
        if (int(a), int(b), int(d)) != case:
            raise ValueError(f'wrong BER case {case}')
        data = bytes(i % 256 for i in range(n))
        arcs = (2, n, 840, 16384)
        value = record.clone()
        value['number'], value['oid'], value['payload'] = n - 127, arcs, data
        wire = bytes.fromhex(raw)
        if encoder.encode(value, defMode=bool(definite), maxChunkSize=width) != wire:
            raise ValueError(f'BER encoding mismatch {case}')
        decoded, rest = decoder.decode(wire, asn1Spec=record)
        if (rest or int(decoded['number']) != n - 127 or tuple(decoded['oid']) != arcs
                or bytes(decoded['payload']) != data):
            raise ValueError(f'BER decoding mismatch {case}')
        count += 1
    print(f'BER {version}: {count} staged and streamed records match pyasn1 {pyasn1.__version__} encode and decode')
