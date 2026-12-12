//! Fixed public examples checked against expected octets, not just round trips.
use super::*;
use brynja_encoding_der::{Asn1Error, BasicError, BasicValue, RealParts};

fn check_contents(kind: BasicType, wire: &[u8], error: Option<BasicError>) {
    let l = limits();
    let body = &wire[2..];
    let schema = Schema::primitive(kind);
    let decoded = kind.decode_exact::<8>(wire, l.der);
    let constructed = kind.from_contents(body, 16);
    let mut stage = [0; 20];
    let mut slots = [Slot::EMPTY];
    let written = schema.prepare::<8>(Input::Primitive(body), l, &mut stage, &mut slots);
    assert_eq!(decoded.err(), error);
    assert_eq!(constructed.err(), error);
    if let Some(reason) = error {
        assert_eq!(written.err(), Some(Error::Value(reason)));
    } else {
        assert_eq!(written.unwrap().encoded(), wire);
    }
}

#[test]
fn primitive_examples_check_contents_independently_of_round_trips() {
    use Asn1Error::{InvalidBitString, InvalidBoolean, InvalidInteger, InvalidObjectIdentifier};
    use BasicError::Value;
    use BasicType::{BitString, Enumerated, ObjectIdentifier, RelativeOid};
    for byte in 0..=u8::MAX {
        check_contents(
            Boolean,
            &[1, 1, byte],
            (!matches!(byte, 0 | 255)).then_some(Value(InvalidBoolean)),
        );
        // A byte with n unused bits represents a multiple of 2^n.
        for n in 0..=7 {
            let aligned = u16::from(byte) % (1u16 << n) == 0;
            check_contents(
                BitString,
                &[3, 2, n, byte],
                (!aligned).then_some(Value(InvalidBitString)),
            );
        }
    }
    check_contents(BitString, &[3, 1, 0], None);
    check_contents(BitString, &[3, 1, 1], Some(Value(InvalidBitString)));
    check_contents(BitString, &[3, 2, 8, 0], Some(Value(InvalidBitString)));
    check_contents(Null, &[5, 0], None);
    check_contents(Null, &[5, 1, 0], Some(BasicError::InvalidNull));
    for (kind, tag) in [(Integer, 2), (Enumerated, 10)] {
        for (contents, valid) in [
            ([0, 0x7f], false),
            ([0, 0x80], true),
            ([0xff, 0x7f], true),
            ([0xff, 0x80], false),
        ] {
            let [a, b] = contents;
            check_contents(
                kind,
                &[tag, 2, a, b],
                (!valid).then_some(Value(InvalidInteger)),
            );
        }
    }
    for (kind, tag) in [(ObjectIdentifier, 6), (RelativeOid, 13)] {
        // A zero payload continuation is allowed inside a group, not at its start.
        check_contents(kind, &[tag, 3, 0x81, 0x80, 0], None);
        for wire in [[tag, 3, 42, 0x80, 0], [tag, 3, 42, 0, 0x81]] {
            check_contents(kind, &wire, Some(Value(InvalidObjectIdentifier)));
        }
    }
}

#[test]
fn numeric_constructors_match_signed_widths_and_exact_real_octets() {
    for n in 0..=u16::MAX {
        let [hi, lo] = n.to_be_bytes();
        let signed = i16::from_be_bytes([hi, lo]);
        let extended = i32::from(signed).to_be_bytes();
        let expected = if i8::try_from(signed).is_ok() {
            &extended[3..]
        } else {
            &extended[2..]
        };
        assert_eq!(
            BasicValue::normalize_integer(&extended, 4)
                .unwrap()
                .contents(),
            expected
        );
        let positive = i32::from(n).to_be_bytes();
        let width = match n {
            0..=127 => 1,
            128..=32767 => 2,
            _ => 3,
        };
        let mut stage = [0xa5; 4];
        let value = BasicValue::unsigned_integer(&[hi, lo], 3, &mut stage).unwrap();
        assert_eq!(value.contents(), &positive[4 - width..]);
        assert!(stage[width..].iter().all(|b| *b == 0xa5));
    }
    for (parts, wire) in [
        (
            RealParts::Binary {
                negative: true,
                magnitude: &[3],
                exponent: &[0xfe],
            },
            &[9, 3, 0xc0, 0xfe, 3][..],
        ),
        (
            RealParts::Binary {
                negative: false,
                magnitude: &[1],
                exponent: &[0, 128],
            },
            &[9, 4, 0x81, 0, 128, 1],
        ),
        (
            RealParts::Decimal {
                negative: true,
                coefficient: b"75",
                exponent: b"-2",
            },
            b"\x09\x08\x03-75.E-2",
        ),
    ] {
        let mut stage = [0; 12];
        let real = parts.encode(&mut stage, 12).unwrap();
        assert_eq!(real.contents(), &wire[2..]);
        emit(
            Schema::primitive(BasicType::Real),
            Input::Primitive(real.contents()),
            wire,
        );
        let decoded = BasicType::Real
            .decode_exact::<8>(wire, limits().der)
            .unwrap();
        assert!(decoded.real_parts().unwrap() == parts);
    }
}

#[test]
fn tagged_choice_in_set_omits_default_inside_bounded_sequence() {
    let mut slots = [Slot::EMPTY];
    let default = BOOL.decode_exact::<8>(FALSE, limits(), &mut slots).unwrap();
    let alternatives = [INT.explicit(C, 0).unwrap(), INT.implicit(C, 31).unwrap()];
    let fields = [
        Field::required(Schema::choice(&alternatives).unwrap()),
        Field::defaulted(&default),
    ];
    let set = Schema::set(&fields).unwrap();
    let first = &[49, 5, 0xa0, 3, 2, 1, 1];
    let second = &[49, 7, 1, 1, 255, 0x9f, 31, 1, 1];
    emit(
        set,
        Input::Children(&mut [Child::field(0, &first[2..]), Child::field(1, FALSE)]),
        first,
    );
    emit(
        set,
        Input::Children(&mut [Child::field(0, &second[5..]), Child::field(1, TRUE)]),
        second,
    );
    let pair = set.sequence_of(2, 2).unwrap();
    let expected = [
        48, 16, 49, 5, 0xa0, 3, 2, 1, 1, 49, 7, 1, 1, 255, 0x9f, 31, 1, 1,
    ];
    emit(
        pair,
        Input::Children(&mut [Child::item(first), Child::item(second)]),
        &expected,
    );
    assert_eq!(
        reject_write(pair, &mut [Child::item(first)]),
        Error::Membership
    );
    let mut present = expected;
    present[13] = 0;
    assert_eq!(read(pair, &present), Err(Error::DefaultPresent));
}

#[cfg(feature = "secret-output")]
#[test]
fn guarded_collection_matches_public_order_and_clears_after_late_error() {
    use brynja_core::SecretRegionInitialization;
    use secret::{Child as GuardedChild, Destination, Input as Guarded};
    let set = INT.set_of(2, 2).unwrap();
    let big = &[2, 2, 0, 128];
    let expected = [49, 7, 2, 1, 1, 2, 2, 0, 128];
    emit(
        set,
        Input::Children(&mut [Child::item(big), Child::item(ONE)]),
        &expected,
    );
    let mut source = [0; 2];
    let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
    init.write(&big[2..]).unwrap();
    let region = init.finish().unwrap();
    let mut inner = [0xaa; 4];
    let child = Destination::new(&mut inner)
        .unwrap()
        .encode::<8, 1>(INT, Guarded::Primitive(&region), limits())
        .unwrap();
    let mut slots = [Slot::EMPTY];
    let one = INT.decode_exact::<8>(ONE, limits(), &mut slots).unwrap();
    let children = [
        GuardedChild::field(0, &child),
        GuardedChild::public(0, &one),
    ];
    let mut out = [0xaa; 9];
    assert_eq!(
        Destination::new(&mut out)
            .unwrap()
            .encode::<8, 2>(set, Guarded::Children(&children), limits())
            .err(),
        Some(Error::Workspace)
    );
    assert_eq!(out, [0; 9]);
    out.fill(0xaa);
    let encoded = Destination::new(&mut out)
        .unwrap()
        .encode::<8, 3>(set, Guarded::Children(&children), limits())
        .unwrap();
    assert_eq!(encoded.into_region().expose(), expected);
    assert_eq!(out, [0; 9]);
    drop((child, region));
    assert_eq!(inner, [0; 4]);
    assert_eq!(source, [0; 2]);
}
