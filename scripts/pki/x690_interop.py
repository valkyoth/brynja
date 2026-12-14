"""Independent exact-byte check of public package examples (not a canonicality oracle)."""
import re

import ber_interop


def cer_cases():
    """Host-only supplement: independent writer bytes and a decoder for each case."""
    ber_interop.verified_version()
    from pyasn1.codec.cer import encoder
    from pyasn1.type import namedtype as nt, tag, univ

    def context(n):
        return tag.Tag(tag.tagClassContext, tag.tagFormatSimple, n)

    def fields(**types):
        return nt.NamedTypes(*(nt.NamedType(name, ty) for name, ty in types.items()))

    def sequence(number, **types):
        outer = tag.Tag(tag.tagClassUniversal, tag.tagFormatConstructed, number)
        return univ.Sequence(componentType=fields(**types)).subtype(implicitTag=outer)

    # X.690 §§8.6, 9.2: count octets consume one of each fragment's 1000
    # contents octets. pyasn1 0.6.5 instead chunks at 1000 *data* octets.
    data = bytes(range(251)) * 4
    first = bytes.fromhex('03 82 03 e8 00') + data[:999]
    for n in (999, 1000, 1001):
        value = univ.BitString(hexValue=data[:n].hex())
        if n == 999:
            wire = encoder.encode(value)
            if wire != first:
                raise ValueError('BIT STRING primitive threshold changed')
        else:
            wire = b'\x23\x80' + first + bytes([3, n - 998, 0]) + data[999:n] + b'\0\0'
        yield f'bits-{n}', wire, value

    # §11.2.2: the last one is at position 8, not the end of the storage.
    named = univ.BitString(binValue='100000001')
    yield 'named', encoder.encode(named), named
    implicit = univ.OctetString(data[:1001]).subtype(implicitTag=context(0))
    yield 'implicit', encoder.encode(implicit), implicit
    binary = univ.Real((1, 2, -3))
    yield 'binary', encoder.encode(binary), binary
    # §11.3.2: pyasn1 emits 75E-2, not CER's 75.E-2.
    yield 'nr3', b'\x09\x07\x0375.E-2', univ.Real((75, 10, -2))

    for flag in (False, True):
        record = univ.Sequence(componentType=nt.NamedTypes(
            nt.NamedType('n', univ.Integer()), nt.DefaultedNamedType('flag', univ.Boolean(False))))
        record['n'], record['flag'] = 5, flag
        yield 'changed' if flag else 'default', encoder.encode(record), record

    # §9.3: [0] determines the sort key even though [2] is sent. The
    # pyasn1 indefinite SET decoder cannot dispatch this untagged choice.
    # Decode the fixed selected fields in wire order under universal tag 17.
    low, middle, high = (univ.Integer().subtype(implicitTag=context(i)) for i in range(3))
    choice = univ.Choice(componentType=fields(low=low, high=high))
    group = univ.Set(componentType=fields(middle=middle, branch=choice))
    group['middle'], group['branch']['high'] = 8, 7
    ordered = sequence(17, high=high, middle=middle)
    ordered['high'], ordered['middle'] = 7, 8
    yield 'choice', encoder.encode(group), ordered

    # X.690 §§8.16–18: associated structures restricted to the chosen arms.
    external = sequence(8, oid=univ.ObjectIdentifier(),
                        octets=univ.OctetString().subtype(implicitTag=context(1)))
    external['oid'], external['octets'] = (1, 2, 3), b'abc'
    yield 'external', encoder.encode(external), external
    wrapper = univ.Sequence(componentType=fields(
        syntax=univ.ObjectIdentifier().subtype(implicitTag=context(1)))).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0))
    pdv = sequence(11, identification=wrapper, data=univ.OctetString().subtype(implicitTag=context(2)))
    pdv['identification']['syntax'], pdv['data'] = (1, 2, 3), b'abc'
    yield 'pdv', encoder.encode(pdv), pdv


def compare_cer(output, cases):
    """Decode the actual Rust output and require exact order, bytes and cardinality."""
    from pyasn1.codec.cer import decoder
    for line, (label, expected, value) in zip(output.splitlines(), cases, strict=True):
        if line != f'{label} {expected.hex()}':
            raise ValueError(f'{label}: CER wire mismatch')
        wire = bytes.fromhex(line.split()[1])
        decoded, rest = decoder.decode(wire, asn1Spec=value.clone())
        if label == 'default':
            # pyasn1 materializes an omitted DEFAULT only when accessed.
            if bool(decoded['flag']):
                raise ValueError('wrong default flag')
        if rest or decoded != value:
            raise ValueError(f'{label}: independent CER decoding mismatch')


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
