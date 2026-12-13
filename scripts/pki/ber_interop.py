"""Independent public BER comparison required at acceptance, not by codec libraries."""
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


def verified_version():
    try:
        require_version(metadata.version('pyasn1'))
        import pyasn1
    except (metadata.PackageNotFoundError, ModuleNotFoundError) as error:
        raise ValueError('Missing pyasn1; install the pinned wheel as described in '
                         'assurance/ber-foundation/README.md#checks') from error
    require_version(pyasn1.__version__)
    return pyasn1.__version__


def compare_answers(rows):
    """Cross-check a subset of the public BER-WIRE transcript, never private buffers."""
    version = verified_version()
    from pyasn1.codec.ber import decoder, encoder
    from pyasn1.type import char, univ, useful
    from ber_answers import LEXICAL, TEXT

    classes = {
        7: useful.ObjectDescriptor, 12: char.UTF8String, 18: char.NumericString,
        19: char.PrintableString, 20: char.TeletexString, 21: char.VideotexString,
        22: char.IA5String, 25: char.GraphicString, 26: char.VisibleString,
        27: char.GeneralString, 28: char.UniversalString, 30: char.BMPString,
    }
    bits, octets = univ.BitString(binValue='10000001101'), univ.OctetString(b'A\0B')
    exact = [cls(TEXT[tag]) for tag, cls in classes.items()]
    exact.extend([useful.UTCTime(LEXICAL[23]), useful.GeneralizedTime(LEXICAL[24]),
                  univ.Integer(-129), univ.Enumerated(128), univ.Null(''), bits, octets,
                  univ.RelativeOID((100, 16384)), univ.ObjectIdentifier((2, 100, 16384))])
    for collection in (univ.SequenceOf, univ.SetOf):
        items = collection(componentType=univ.Integer())
        items.extend([-2, 3, -2])
        exact.append(items)

    def decode(wire, value):
        decoded, rest = decoder.decode(wire, asn1Spec=value.clone())
        if rest or decoded != value:
            raise ValueError(f'BER value mismatch for {type(value).__name__}')

    # These forms agree byte-for-byte, and are also the inputs checked by
    # the packaged Rust reader. No canonical BER representation is assumed.
    for value in exact:
        encoded = encoder.encode(value)
        if rows[encoded] != 1:
            raise ValueError(f'BER wire mismatch for {type(value).__name__}')
        decode(encoded, value)
    # For TRUE, binary REAL and segmented strings the tools choose
    # different legal forms. Decode the actual Rust bytes semantically.
    alternative = {1: univ.Boolean(True), 9: univ.Real(-1.5), 0x23: bits, 0x24: octets}
    for tag, value in alternative.items():
        wire, = (row for row in rows.elements() if row[0] == tag)
        decode(wire, value)
    print(f'pyasn1 {version}: {len(exact)} exact BER pairs, {len(alternative)} alternative encodings')


def compare(run, cargo, consumer, env, flags, version):
    installed = verified_version()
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
    print(f'BER {version}: {count} staged and streamed records match pyasn1 {installed} encode and decode')
