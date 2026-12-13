//! Independent basic-value encodings, including alternatives not admitted by DER.
mod encode;
use brynja_encoding_ber::{
    BasicType::{self, *},
    CharacterStringKind as Text, EncodeError as Error, GeneralStringProfile,
    LengthForm::{Definite, Indefinite, Long},
    schema::{
        Input::{Primitive, Segments},
        Schema,
        Segment::{Bits, Encoded, Octets},
    },
};
use encode::{check, reject};

#[test]
fn signed_unsigned_boolean_and_bit_constructors() -> Result<(), Error> {
    use brynja_encoding_ber::schema::Input;
    for (flag, value) in [(true, 255), (false, 0)] {
        check(Schema::basic(Boolean), Input::boolean(flag), &[1, 1, value])?;
    }
    let mut scratch = [0x55; 5];
    check(
        Schema::basic(BitString),
        Input::bits(&[255], 7, &mut scratch)?,
        &[3, 2, 7, 255],
    )?;
    assert_eq!(scratch, [7, 255, 0x55, 0x55, 0x55]);
    assert!(Input::bits(&[], 1, &mut scratch).is_err());
    assert!(Input::bits(&[0], 8, &mut scratch).is_err());
    assert!(Input::bits(&[0], 1, &mut []).is_err());
    assert!(Input::signed(&[]).is_err());
    assert!(Input::unsigned(&[], &mut scratch).is_err());
    assert!(Input::unsigned(&[128], &mut [0]).is_err());
    for x in i16::MIN..=i16::MAX {
        let signed = i32::from(x).to_be_bytes();
        let Primitive(content) = Input::signed(&signed)? else {
            return Err(Error::State);
        };
        let [a, b] = x.to_be_bytes();
        if i8::try_from(x).is_ok() {
            assert_eq!(content, [b]);
        } else {
            assert_eq!(content, [a, b]);
        }
        let Primitive(magnitude) = Input::unsigned(&[0, a, b], &mut scratch)? else {
            return Err(Error::State);
        };
        match u16::from_be_bytes([a, b]) {
            0..=127 => assert_eq!(magnitude, [b]),
            128..=32767 => assert_eq!(magnitude, [a, b]),
            _ => assert_eq!(magnitude, [0, a, b]),
        }
    }
    Ok(())
}

#[test]
fn oid_constructor_handles_the_full_second_arc() -> Result<(), Error> {
    use brynja_encoding_ber::schema::Input;
    let mut scratch = [0x55; 24];
    for (arcs, expected) in [
        (&[0, 39][..], &[39][..]),
        (&[1, 0], &[40]),
        (&[1, 39], &[79]),
        (&[2, 0], &[80]),
        (&[2, 48], &[0x81, 0]),
        (&[1, 2, 840], &[42, 0x86, 0x48]),
        (
            &[2, u64::MAX],
            &[0x82, 128, 128, 128, 128, 128, 128, 128, 128, 79],
        ),
    ] {
        let Primitive(content) = Input::oid(arcs, &mut scratch)? else {
            return Err(Error::State);
        };
        assert_eq!(content, expected);
        let wire = [
            &[6, u8::try_from(expected.len()).map_err(|_| Error::State)?][..],
            expected,
        ]
        .concat();
        check(Schema::basic(ObjectIdentifier), Primitive(content), &wire)?;
        let value = ObjectIdentifier.decode_exact::<8>(&wire, encode::LIMITS, &mut [])?;
        assert_eq!(
            value
                .arcs()
                .ok_or(Error::State)?
                .collect::<Result<Vec<_>, _>>()?,
            arcs
        );
    }
    for bad in [&[][..], &[0], &[0, 40], &[1, 40], &[3, 0]] {
        assert!(Input::oid(bad, &mut scratch).is_err());
    }
    assert!(Input::oid(&[2, u64::MAX], &mut [0; 9]).is_err());
    assert!(Input::relative_oid(&[], &mut scratch).is_err());
    check(
        Schema::basic(RelativeOid),
        Input::relative_oid(&[0, 127, 128, 16384], &mut scratch)?,
        &[13, 7, 0, 127, 129, 0, 129, 128, 0],
    )
}

#[test]
fn exact_real_parts_avoid_float_conversion() -> Result<(), Error> {
    use brynja_encoding_ber::{DecimalForm::*, Real as Part, RealBase::*};
    let mut buf = [0; 32];
    let binary = |base, scale, exponent| Part::Binary {
        negative: true,
        base,
        scale,
        exponent,
        mantissa: &[0, 9],
    };
    let decimal = |form, fraction, exponent| Part::Decimal {
        form,
        negative: true,
        whole: b"12",
        fraction,
        exponent,
    };
    for (value, body) in [
        (Part::PlusZero, &[][..]),
        (Part::MinusZero, &[0x43]),
        (Part::PlusInfinity, &[0x40]),
        (Part::MinusInfinity, &[0x41]),
        (Part::NotANumber, &[0x42]),
        (binary(Two, 3, &[1]), &[0xcc, 1, 0, 9]),
        (binary(Eight, 0, &[0, 1]), &[0xd1, 0, 1, 0, 9]),
        (
            binary(Sixteen, 2, &[1, 0, 0, 0]),
            &[0xeb, 4, 1, 0, 0, 0, 0, 9],
        ),
        (decimal(Nr1, b"", None), b"\x01-12"),
        (decimal(Nr2, b"3", None), b"\x02-12.3"),
        (decimal(Nr3, b"", Some(b"+0")), b"\x03-12.E+0"),
    ] {
        let answer = [
            &[9, u8::try_from(body.len()).map_err(|_| Error::State)?][..],
            body,
        ]
        .concat();
        check(Schema::basic(Real), value.encode(&mut buf)?, &answer)?;
        if !body.is_empty() && !matches!(body, [0x40..=0x43]) {
            assert!(value.encode(&mut []).is_err());
        }
    }
    for invalid in [
        binary(Two, 4, &[1]),
        binary(Two, 1, &[]),
        binary(Eight, 0, &[0; 4]),
        binary(Two, 1, &[1; 256]),
        decimal(Nr1, b"0", None),
        decimal(Nr3, b"0", None),
        decimal(Nr2, b"1", Some(b"2")),
        decimal(Nr3, b"1", Some(b"0")),
        decimal(Nr2, b"1.", None),
    ] {
        assert!(invalid.encode(&mut buf).is_err());
    }
    Ok(())
}

fn primitive(kind: BasicType, tag: &[u8], yes: &[&[u8]], no: &[&[u8]]) -> Result<(), Error> {
    for &body in yes {
        let n = u8::try_from(body.len()).map_err(|_| Error::ContentsLength)?;
        let answer = [tag, &[n], body].concat();
        check(Schema::basic(kind), Primitive(body), &answer)?;
    }
    for &body in no {
        reject(Schema::basic(kind), Primitive(body));
    }
    Ok(())
}

#[test]
fn boolean_true_false_and_null() -> Result<(), Error> {
    for value in 0..=u8::MAX {
        check(Schema::basic(Boolean), Primitive(&[value]), &[1, 1, value])?;
    }
    primitive(Boolean, &[1], &[], &[b"", &[1, 1]])?;
    primitive(Null, &[5], &[b""], &[b"\0"])?;
    reject(Schema::basic(Null), Segments(Definite, &[]));
    Ok(())
}

#[test]
fn signed_integer_and_enumerated_membership() -> Result<(), Error> {
    let boundaries: &[&[u8]] = &[&[0xff, 0x7f], &[0x80], &[0xff], &[0], &[127], &[0, 128]];
    let invalid: &[&[u8]] = &[&[], &[0, 127], &[0xff, 0x80]];
    primitive(Integer, &[2], boundaries, invalid)?;
    primitive(Enumerated, &[10], boundaries, invalid)?;
    let enumeration = Schema::enumerated(boundaries)?;
    check(enumeration, Primitive(&[0, 128]), &[10, 2, 0, 128])?;
    reject(enumeration, Primitive(&[1]));
    reject(enumeration, Primitive(&[0, 0]));
    let big = [1; 257];
    check(
        Schema::basic(Integer),
        Primitive(&big),
        &[&[2, 0x82, 1, 1][..], &big].concat(),
    )
}

#[test]
fn real_preserves_binary_special_decimal_and_zero_forms() -> Result<(), Error> {
    primitive(
        Real,
        &[9],
        &[
            &[],
            &[0x40],
            &[0x41],
            &[0x42],
            &[0x43],
            &[0x80, 0, 1],
            &[0x9c, 0xfe, 2],
            &[0xe1, 0, 128, 3],
            b"\x01  +001",
            b"\x02-,015",
            b"\x03 -1.50e-002",
        ],
        &[
            &[0],
            &[0xb0, 0, 1],
            &[0x80, 1],
            &[0x83, 0, 1],
            b"\x01-0",
            b"\x02.",
            b"\x031E2",
        ],
    )
}

#[test]
fn object_identifiers_and_iri_alphabets() -> Result<(), Error> {
    primitive(
        ObjectIdentifier,
        &[6],
        &[
            &[0],
            &[39],
            &[40],
            &[79],
            &[80],
            &[0x81, 0, 0x7f, 0x81, 0],
            &[42, 0x86, 0x48],
        ],
        &[&[], &[0x80, 1], &[42, 0x81]],
    )?;
    primitive(
        RelativeOid,
        &[13],
        &[&[0], &[42, 0x81, 0, 0x81, 0x80, 0]],
        &[&[], &[0x80, 0], &[0x81]],
    )?;
    primitive(
        OidIri,
        &[31, 35],
        &[b"/1/2/840"],
        &[b"/3/2", b"/0//1", b"/1/\xff"],
    )?;
    primitive(
        RelativeOidIri,
        &[31, 36],
        &[b"3/2", "é".as_bytes()],
        &[b"/1", b"03", b"\xff"],
    )
}

#[test]
fn segmented_bits_nested_alignment_and_named_positions() -> Result<(), Error> {
    let schema = Schema::basic(BitString);
    check(schema, Segments(Definite, &[]), &[0x23, 0])?;
    for unused in 0..=7 {
        let last = Bits {
            data: &[0xff],
            unused,
        };
        let parts = [Encoded(&[0x23, 0x80, 3, 2, 0, 1, 0, 0]), last];
        check(
            schema,
            Segments(Indefinite, &parts),
            &[
                0x23, 0x80, 0x23, 0x80, 3, 2, 0, 1, 0, 0, 3, 2, unused, 255, 0, 0,
            ],
        )?;
        if unused != 0 {
            reject(schema, Segments(Definite, &[last, Encoded(&[3, 1, 0])]));
        }
    }
    for bad in [
        Bits {
            data: &[],
            unused: 1,
        },
        Bits {
            data: b"x",
            unused: 8,
        },
        Octets(b"x"),
        Encoded(&[4, 0]),
    ] {
        reject(schema, Segments(Indefinite, &[bad]));
    }
    let named = Schema::named_bits(1);
    check(
        named,
        Segments(
            Definite,
            &[Bits {
                data: &[0x80, 0],
                unused: 0,
            }],
        ),
        &[0x23, 5, 3, 3, 0, 128, 0],
    )?;
    reject(named, Primitive(&[6, 0xc0]));
    Ok(())
}

#[test]
fn nested_octets_and_segment_boundaries() -> Result<(), Error> {
    let schema = Schema::basic(OctetString);
    check(schema, Primitive(&[]), &[4, 0])?;
    check(
        schema,
        Segments(
            Long(2),
            &[
                Octets(b""),
                Encoded(b"\x24\x80\x04\x01x\0\0"),
                Octets(b"\0\0"),
            ],
        ),
        b"\x24\x82\0\x0d\x04\0\x24\x80\x04\x01x\0\0\x04\x02\0\0",
    )?;
    reject(schema, Segments(Definite, &[Encoded(&[4, 0, 4, 0])]));
    reject(schema, Segments(Definite, &[Encoded(&[4]), Encoded(&[0])]));
    reject(schema, Segments(Definite, &[Encoded(&[3, 1, 0])]));
    Ok(())
}

#[test]
fn repertoires_split_characters_and_agreement() -> Result<(), Error> {
    for (kind, tag, body, bad) in [
        (CharacterString(Text::Numeric), 18, &b"12 3"[..], &b"+"[..]),
        (CharacterString(Text::Printable), 19, b"A+", b"@"),
        (CharacterString(Text::Ia5), 22, b"\0z", b"\x80"),
        (CharacterString(Text::Visible), 26, b" ~", b"\x7f"),
        (CharacterString(Text::Utf8), 12, "é".as_bytes(), b"\xc0\x80"),
        (CharacterString(Text::Bmp), 30, b"\0A", b"\xd8\0"),
        (
            CharacterString(Text::Universal),
            28,
            b"\0\x01\0\0",
            b"\0\0\0",
        ),
        (ObjectDescriptor, 7, b"A\x1b$B!!", b"\x1b$B!"),
        (TeletexString, 20, b"\x1b!E\x1b\"H\x1b*B\x19A", b"\x1b!@"),
        (VideotexString, 21, b"\x1b!@\x1b\"A", b"\x1b(B"),
        (GraphicString, 25, b"xyz", b"\x1b!@"),
        (GeneralString, 27, b"\x1b(B\x1b(B", b"\x1b"),
        (UtcTime, 23, b"8201020700-0500", b"2502291200Z"),
        (GeneralizedTime, 24, b"1985110621,140-02", b"2024023021Z"),
    ] {
        primitive(kind, &[tag], &[body], &[bad])?;
        let parts: Vec<_> = body.chunks(1).map(Octets).collect();
        let mut answer = vec![tag | 32, 128];
        for &byte in body {
            answer.extend([4, 1, byte]);
        }
        answer.extend([0, 0]);
        check(Schema::basic(kind), Segments(Indefinite, &parts), &answer)?;
        reject(Schema::basic(kind), Segments(Definite, &[Octets(bad)]));
    }
    let body = b"\x1b&@\x1b$B!!\x1b!F\x1cN";
    reject(Schema::basic(GeneralString), Primitive(body));
    let agreed = Schema::general_string(GeneralStringProfile::STANDARD.with_japan_marc_cex());
    check(agreed, Primitive(body), &[&[27, 13][..], body].concat())
}

#[test]
fn modern_time_and_compact_date_forms() -> Result<(), Error> {
    primitive(
        Time,
        &[14],
        &[b"2016-12-31T23:59:60Z", b"P2W"],
        &[b"2023-366", b"R/P", b"\xff"],
    )?;
    primitive(
        Date,
        &[31, 31],
        &[b"20000229"],
        &[b"19000229", b"2024-02-29"],
    )?;
    primitive(
        TimeOfDay,
        &[31, 32],
        &[b"240000"],
        &[b"240001", b"23:59:59"],
    )?;
    primitive(
        DateTime,
        &[31, 33],
        &[b"20241231240000"],
        &[b"20250229000000"],
    )?;
    primitive(
        Duration,
        &[31, 34],
        &[b"T1,50S", b"3DT12H"],
        &[b"", b"P1D", b"1M1Y"],
    )
}
