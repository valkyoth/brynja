//! Independent, hand-encoded X.690 §8 examples. Do not construct expected
//! identifiers, lengths or contents using the library under test.
use super::{Input, Schema, ber, pair, receive};
use ber::LengthForm::Indefinite;
use ber::schema::Segment;
use ber::{BasicType as B, BasicValue, CharacterStringKind as Text, Real, RealBase, Temporal};

fn scalar(kind: B, input: Input<'_>, wire: &[u8], check: impl Fn(BasicValue<'_>)) {
    pair(Schema::basic(kind), input, wire, |doc| {
        let v = doc.node(0).unwrap().value().unwrap();
        assert_eq!(v.kind(), kind);
        assert_eq!(v.encoded(), wire);
        check(v);
    });
}

#[cfg_attr(test, test)]
pub fn scalars() {
    // §§8.2–5, 8.8. A 01 TRUE can be sent as FF with no change of value.
    receive(Schema::basic(B::Boolean), b"\x01\x81\x01\x01", |d| {
        assert_eq!(d.node(0).unwrap().value().unwrap().boolean(), Some(true));
    });
    scalar(B::Boolean, Input::Primitive(&[255]), b"\x01\x01\xff", |v| {
        assert_eq!(v.boolean(), Some(true))
    });
    scalar(
        B::Integer,
        Input::signed(&(-129_i32).to_be_bytes()).unwrap(),
        b"\x02\x02\xff\x7f",
        |v| assert_eq!(v.integer(), Ok(-129)),
    );
    pair(
        Schema::enumerated(&[&[0], &[0, 128]]).unwrap(),
        Input::unsigned(&[128], &mut [0; 2]).unwrap(),
        b"\x0a\x02\x00\x80",
        |d| {
            assert_eq!(d.node(0).unwrap().value().unwrap().integer(), Ok(128));
        },
    );
    // -3 * 2^2 * 8^(-1) = -1.5. Byte D8 selects minus, base 8 and scale 2.
    let binary = Real::Binary {
        negative: true,
        mantissa: &[3],
        scale: 2,
        base: RealBase::Eight,
        exponent: &[255],
    };
    scalar(
        B::Real,
        binary.encode(&mut [0; 8]).unwrap(),
        b"\x09\x03\xd8\xff\x03",
        |v| {
            assert!(matches!(
                v.real(),
                Some(Real::Binary {
                    negative: true,
                    mantissa: [3],
                    scale: 2,
                    base: RealBase::Eight,
                    exponent: [255],
                })
            ))
        },
    );
    scalar(B::Null, Input::Primitive(&[]), b"\x05\0", |v| {
        assert!(v.payload().is_empty())
    });
}

#[cfg_attr(test, test)]
pub fn clocks() {
    // §§8.25–26. Preserve a sender's short year, offset and precision;
    // a protocol must supply any century or timezone interpretation.
    let date = ber::Date {
        year: 2024,
        month: 2,
        day: 29,
    };
    let local = ber::Clock {
        hour: 15,
        minute: Some(30),
        second: Some(45),
        fraction: b"",
        offset_minutes: None,
    };
    let cases: &[(B, &[u8], &[u8], Temporal<'_>)] = &[
        (
            B::UtcTime,
            b"2402291530+0130",
            b"\x17\x0f2402291530+0130",
            Temporal::UtcTime {
                year: 24,
                month: 2,
                day: 29,
                clock: ber::Clock {
                    second: None,
                    offset_minutes: Some(90),
                    ..local
                },
            },
        ),
        (
            B::GeneralizedTime,
            b"20240229153045,120Z",
            b"\x18\x1320240229153045,120Z",
            Temporal::GeneralizedTime(
                date,
                ber::Clock {
                    fraction: b"120",
                    offset_minutes: Some(0),
                    ..local
                },
            ),
        ),
        (B::Time, b"P2W", b"\x0e\x03P2W", Temporal::Time("P2W")),
        (
            B::Date,
            b"20240229",
            b"\x1f\x1f\x0820240229",
            Temporal::Date(date),
        ),
        (
            B::TimeOfDay,
            b"153045",
            b"\x1f\x20\x06153045",
            Temporal::TimeOfDay(local),
        ),
        (
            B::DateTime,
            b"20240229153045",
            b"\x1f\x21\x0e20240229153045",
            Temporal::DateTime(date, local),
        ),
        (
            B::Duration,
            b"2DT3M",
            b"\x1f\x22\x052DT3M",
            Temporal::Duration("2DT3M"),
        ),
    ];
    for &(kind, contents, wire, expected) in cases {
        scalar(kind, Input::Primitive(contents), wire, |v| {
            let temporal = v.temporal().unwrap();
            assert_eq!(temporal, expected);
            assert_eq!(temporal.utc_date(20), (kind == B::UtcTime).then_some(date));
        });
    }
}

#[cfg_attr(test, test)]
pub fn fragments() {
    // §§8.6–7. Padding bits are not data. Preserve their actual wire values.
    let bits = [
        Segment::Bits {
            data: &[0x81],
            unused: 0,
        },
        Segment::Bits {
            data: &[0xbf],
            unused: 5,
        },
    ];
    let wire = b"\x23\x80\x03\x02\0\x81\x03\x02\x05\xbf\0\0";
    let check = |v: BasicValue<'_>| {
        let b = v.bits().unwrap();
        assert_eq!(b.len_bits(), Ok(11));
        for (i, bit) in b"10000001101".iter().enumerate() {
            assert_eq!(b.get(i), Some(*bit == b'1'));
        }
        assert_eq!(b.get(11), None);
    };
    scalar(
        B::BitString,
        Input::Segments(Indefinite, &bits),
        wire,
        check,
    );
    scalar(
        B::BitString,
        Input::bits(&[0x81, 0xa0], 5, &mut [0; 3]).unwrap(),
        b"\x03\x03\x05\x81\xa0",
        check,
    );
    let nested = [
        Segment::Octets(b"A"),
        Segment::Encoded(b"\x24\x04\x04\x02\0B"),
    ];
    let payload = |v: BasicValue<'_>| assert_eq!(v.payload(), b"A\0B");
    scalar(
        B::OctetString,
        Input::Segments(Indefinite, &nested),
        b"\x24\x80\x04\x01A\x24\x04\x04\x02\0B\0\0",
        payload,
    );
    scalar(
        B::OctetString,
        Input::Primitive(b"A\0B"),
        b"\x04\x03A\0B",
        payload,
    );
}

#[cfg_attr(test, test)]
pub fn object_identifiers() {
    // §§8.19–22. 2*40+100=180 -> 81 34; 16384 -> 81 80 00.
    scalar(
        B::ObjectIdentifier,
        Input::oid(&[2, 100, 16384], &mut [0; 8]).unwrap(),
        b"\x06\x05\x81\x34\x81\x80\0",
        |v| assert!(v.arcs().unwrap().eq([Ok(2), Ok(100), Ok(16384)])),
    );
    scalar(
        B::RelativeOid,
        Input::relative_oid(&[100, 16384], &mut [0; 8]).unwrap(),
        b"\x0d\x04\x64\x81\x80\0",
        |v| assert!(v.arcs().unwrap().eq([Ok(100), Ok(16384)])),
    );
    scalar(
        B::OidIri,
        Input::Primitive(b"/ISO/3"),
        b"\x1f\x23\x06/ISO/3",
        |v| assert_eq!(core::str::from_utf8(v.payload()), Ok("/ISO/3")),
    );
    scalar(
        B::RelativeOidIri,
        Input::Primitive(b"3/6"),
        b"\x1f\x24\x033/6",
        |v| assert_eq!(core::str::from_utf8(v.payload()), Ok("3/6")),
    );
}

#[cfg_attr(test, test)]
pub fn repertoires() {
    // §§8.23, 8.25. Restricted strings segment as OCTET STRING, even
    // inside one code point. The four registered sets start in G0.
    use B::CharacterString as TextOf;
    let cases: &[(B, &[u8], &[u8])] = &[
        (B::ObjectDescriptor, b"Id", b"\x07\x02Id"),
        (TextOf(Text::Utf8), "π".as_bytes(), b"\x0c\x02\xcf\x80"),
        (TextOf(Text::Numeric), b"1 0", b"\x12\x031 0"),
        (TextOf(Text::Printable), b"A+", b"\x13\x02A+"),
        (B::TeletexString, b"T", b"\x14\x01T"),
        (B::VideotexString, b"V", b"\x15\x01V"),
        (TextOf(Text::Ia5), b"@", b"\x16\x01@"),
        (B::GraphicString, b"G", b"\x19\x01G"),
        (TextOf(Text::Visible), b"~", b"\x1a\x01~"),
        (B::GeneralString, b"S", b"\x1b\x01S"),
        (
            TextOf(Text::Universal),
            b"\0\0\x03\xc0",
            b"\x1c\x04\0\0\x03\xc0",
        ),
        (TextOf(Text::Bmp), b"\x03\xc0", b"\x1e\x02\x03\xc0"),
    ];
    for &(kind, data, wire) in cases {
        scalar(kind, Input::Primitive(data), wire, |v| {
            assert_eq!(v.payload(), data)
        });
        let parts = [Segment::Octets(&data[..1]), Segment::Octets(&data[1..])];
        let mut segmented = [0; 16];
        segmented[..5].copy_from_slice(&[wire[0] | 32, 0x80, 4, 1, data[0]]);
        segmented[5] = 4;
        segmented[6] = u8::try_from(data.len() - 1).unwrap();
        segmented[7..6 + data.len()].copy_from_slice(&data[1..]);
        scalar(
            kind,
            Input::Segments(Indefinite, &parts),
            &segmented[..8 + data.len()],
            |v| assert_eq!(v.payload(), data),
        );
    }
}
