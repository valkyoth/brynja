"""Independent exact-byte check of public package examples (not a canonicality oracle)."""
import re

import ber_interop


def answers(joint):
    """Build the abstract values separately from the Rust representations."""
    ber_interop.verified_version()
    from pyasn1.codec.ber import encoder as be, decoder as bd
    from pyasn1.codec.cer import encoder as ce, decoder as cd
    from pyasn1.codec.der import encoder as de, decoder as dd
    from pyasn1.type import char, univ, useful

    ordered = univ.SequenceOf(componentType=univ.Integer())
    ordered.extend([2, 1, 1])
    sorted_items = univ.SetOf(componentType=univ.Integer())
    sorted_items.extend([2, 1, 1])
    values = {
        'true': univ.Boolean(True), 'negative': univ.Integer(-129), 'enum': univ.Enumerated(128),
        'null': univ.Null(''), 'bits': univ.BitString(binValue='101'),
        'oid': univ.ObjectIdentifier((2, 100, 16384)), 'relative': univ.RelativeOID((0, 127, 128)),
        'utf8': char.UTF8String('雪'), 'utc': useful.UTCTime('240229120101Z'),
        'general': useful.GeneralizedTime('20240229120101.5Z'), 'ordered': ordered, 'sorted': sorted_items,
        'threshold': univ.OctetString(b'a' * 1000), 'split': univ.OctetString(b'a' * 1001),
        'multiple': univ.OctetString(b'a' * 2000),
    }
    result = {label: (ce, cd, value) for label, value in values.items()}
    if joint:
        result.update({'der-flat': (de, dd, values['split']), 'ber-flat': (be, bd, values['split'])})
    return result


def compare(output, references):
    """Rust checks the same exact bytes on input; compare one transcript per route."""
    seen = set()
    for line in output.splitlines():
        if not line.startswith('X690-WIRE'):
            continue
        row = re.fullmatch(r'X690-WIRE ([a-z0-9-]+) \[([0-9a-f]{2}(?:, [0-9a-f]{2})*)\]', line)
        if not row or row[1] not in references or row[1] in seen:
            raise ValueError('bad, unexpected or duplicate X.690 answer')
        name = row[1]
        seen.add(name)
        encoder, decoder, value = references[name]
        wire = bytes.fromhex(row[2].replace(', ', ''))
        if encoder.encode(value) != wire:
            raise ValueError(f'{name}: independent encoding mismatch')
        decoded, rest = decoder.decode(wire, asn1Spec=value.clone())
        # SET OF has no semantic order. Preserve multiplicity.
        valid = sorted(decoded) == sorted(value) if name == 'sorted' else decoded == value
        if rest or not valid:
            raise ValueError(f'{name}: independent decoding mismatch')
    if seen != references.keys():
        raise ValueError(f'missing X.690 answers: {references.keys() - seen}')
    return len(seen)
