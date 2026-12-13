//! X.680 Tables 1 and 8: original identifiers and permitted forms.
//! Do not build expected identifiers from BasicType::tag.
use brynja_encoding_ber::{
    BasicType::{self, *},
    BerLimits, CharacterStringKind as Text, DecodeError as Error, DecodeLimits, TagClass,
    schema::{Schema, Slot},
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 8,
        nodes: 256,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

const SCALARS: &[(u8, BasicType, &[u8], bool)] = &[
    (1, Boolean, &[1], false),
    (2, Integer, &[0], false),
    (3, BitString, &[0], true),
    (4, OctetString, b"", true),
    (5, Null, b"", false),
    (6, ObjectIdentifier, &[42], false),
    (7, ObjectDescriptor, b"X", true),
    (9, Real, b"", false),
    (10, Enumerated, &[0], false),
    (12, CharacterString(Text::Utf8), b"X", true),
    (13, RelativeOid, &[1], false),
    (14, Time, b"2024", false),
    (18, CharacterString(Text::Numeric), b"2", true),
    (19, CharacterString(Text::Printable), b"P", true),
    (20, TeletexString, b"", true),
    (21, VideotexString, b"", true),
    (22, CharacterString(Text::Ia5), b"I", true),
    (23, UtcTime, b"2412311200Z", true),
    (24, GeneralizedTime, b"2024123112", true),
    (25, GraphicString, b"X", true),
    (26, CharacterString(Text::Visible), b"V", true),
    (27, GeneralString, b"X", true),
    (28, CharacterString(Text::Universal), b"\0\0\0U", true),
    (30, CharacterString(Text::Bmp), b"\0B", true),
    (31, Date, b"20240101", false),
    (32, TimeOfDay, b"010203", false),
    (33, DateTime, b"20240101010203", false),
    (34, Duration, b"2D", false),
    (35, OidIri, b"/ISO", false),
    (36, RelativeOidIri, b"X", false),
];

#[test]
fn universal_numbers_and_constructed_bit_are_not_inferred() -> Result<(), Error> {
    let mut assigned = vec![8, 11, 16, 17, 29];
    for &(number, kind, data, segments) in SCALARS {
        assigned.push(number);
        assert_eq!(kind.tag(), u64::from(number));
        let id = if number < 31 {
            vec![number]
        } else {
            vec![31, number]
        };
        let len = u8::try_from(data.len()).map_err(|_| Error::Range)?;
        let primitive = [&id[..], &[len], data].concat();
        assert_eq!(
            kind.decode_exact::<8>(&primitive, LIMITS, &mut [])?.kind(),
            kind
        );
        let mut scratch = [0; 32];
        let mut joined = id;
        *joined.first_mut().ok_or(Error::Range)? |= 32;
        joined.extend([128, if number == 3 { 3 } else { 4 }, len]);
        joined.extend(data);
        joined.extend([0, 0]);
        let result = kind.decode_exact::<8>(&joined, LIMITS, &mut scratch);
        if segments {
            assert_eq!(result?.encoded(), joined);
        } else {
            assert_eq!(result.err(), Some(Error::Tag));
        }
    }
    assigned.sort_unstable();
    assert_eq!(assigned, (1..=36).filter(|&n| n != 15).collect::<Vec<_>>());
    Ok(())
}

#[test]
fn implicit_tag_keeps_the_selected_value_contract() -> Result<(), Error> {
    for &(_, kind, data, segments) in SCALARS {
        let schema = Schema::basic(kind).implicit(TagClass::Private, 16384)?;
        let len = u8::try_from(data.len()).map_err(|_| Error::Range)?;
        let wire = [&[0xdf, 0x81, 0x80, 0x00, len], data].concat();
        let mut slots = [Slot::EMPTY];
        let doc = schema.decode_exact::<8>(&wire, LIMITS, &mut slots, &mut [])?;
        let root = doc.node(0).ok_or(Error::Schema)?;
        assert_eq!(root.value().ok_or(Error::Schema)?.kind(), kind);
        assert_eq!(root.frame().header().tag().number(), 16384);
        assert_eq!(root.frame().header().tag().class(), TagClass::Private);
        if !segments {
            assert_eq!(
                schema
                    .decode_exact::<8>(&[0xff, 129, 128, 0, 0], LIMITS, &mut slots, &mut [])
                    .err(),
                Some(Error::Tag)
            );
        }
    }
    for kind in [
        Schema::set(&[])?,
        Schema::sequence(&[])?,
        Schema::CHARACTER_STRING,
        Schema::EMBEDDED_PDV,
    ] {
        let schema = kind.implicit(TagClass::Application, 4)?;
        assert_eq!(
            schema
                .decode_exact::<8>(&[0x44, 0], LIMITS, &mut [Slot::EMPTY], &mut [])
                .err(),
            Some(Error::Tag)
        );
    }
    Ok(())
}
