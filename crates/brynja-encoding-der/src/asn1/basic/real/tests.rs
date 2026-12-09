use super::*;
use crate::{DerLimitBuildError, DerLimits};

fn limits() -> Result<DerLimits, DerLimitBuildError> {
    DerLimits::builder()
        .input_bytes(512)?
        .depth(1)?
        .nodes(1)?
        .children(1)?
        .identifier_octets(1)?
        .length_octets(3)?
        .value_bytes(500)?
        .work(512)?
        .build()
}

#[test]
fn exact_components_match_wire_in_both_directions() -> Result<(), &'static str> {
    use RealParts::*;
    let l = limits().map_err(|_| "limits")?;
    for (parts, wire) in [
        (PlusZero, &b"\x09\0"[..]),
        (MinusZero, b"\x09\x01\x43"),
        (PlusInfinity, b"\x09\x01\x40"),
        (MinusInfinity, b"\x09\x01\x41"),
        (NotANumber, b"\x09\x01\x42"),
        (
            Binary {
                negative: false,
                magnitude: &[1],
                exponent: &[0xff],
            },
            b"\x09\x03\x80\xff\x01",
        ),
        (
            Binary {
                negative: true,
                magnitude: &[3],
                exponent: &[0, 130],
            },
            b"\x09\x04\xc1\x00\x82\x03",
        ),
        (
            Binary {
                negative: false,
                magnitude: &[17],
                exponent: &[0],
            },
            b"\x09\x03\x80\x00\x11",
        ),
        (
            Binary {
                negative: true,
                magnitude: &[0x80, 1],
                exponent: &[0xff, 0x7f, 0xff],
            },
            b"\x09\x06\xc2\xff\x7f\xff\x80\x01",
        ),
        (
            Binary {
                negative: false,
                magnitude: &[0xff],
                exponent: &[1, 0, 0, 0],
            },
            b"\x09\x07\x83\x04\x01\x00\x00\x00\xff",
        ),
        (
            Decimal {
                negative: true,
                coefficient: b"375",
                exponent: b"-3",
            },
            b"\x09\x09\x03-375.E-3",
        ),
        (
            Decimal {
                negative: false,
                coefficient: b"1",
                exponent: b"+0",
            },
            b"\x09\x06\x031.E+0",
        ),
        (
            Decimal {
                negative: false,
                coefficient: b"1001",
                exponent: b"21",
            },
            b"\x09\x09\x031001.E21",
        ),
    ] {
        let value = BasicType::Real
            .decode_exact::<1>(wire, l)
            .map_err(|_| "decode")?;
        assert!(value.real_parts().map_err(|_| "parts")? == parts);
        let mut stage = [0xa5; 64];
        let mut out = [0xa5; 64];
        let encoded = parts.encode(&mut stage, 62).map_err(|_| "encode")?;
        let plan = encoded.plan::<1>(l).map_err(|_| "plan")?;
        assert!(plan.write_exact(&mut out).is_err());
        assert_eq!(out, [0xa5; 64]);
        let dest = out.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(dest).map_err(|_| "write")?;
        assert_eq!(dest, wire);
        assert!(
            stage
                .get(value.contents().len()..)
                .ok_or("stage")?
                .iter()
                .all(|&b| b == 0xa5)
        );
    }
    assert!(matches!(
        BasicValue::boolean(false).real_parts(),
        Err(Asn1Error::UnexpectedTag)
    ));
    Ok(())
}

#[test]
fn ber_alternatives_and_invalid_parts_fail_closed() -> Result<(), &'static str> {
    let invalid = BasicError::Value(Asn1Error::InvalidReal);
    for bytes in [
        &b"\x40\0"[..],
        b"\x44",
        b"\x80",
        b"\x80\0",
        b"\x80\0\0",
        b"\x80\0\x02",
        b"\x80\0\0\x01",
        b"\x81\0\x7f\x01",
        b"\x81\xff\x80\x01",
        b"\x83\0\x01",
        b"\x83\x01\0\x01",
        b"\x83\x04\x01\0\x01",
        b"\x90\0\x01",
        b"\xa0\0\x01",
        b"\x84\0\x01",
        b"\x01\x31",
        b"\x02\x31",
        b"\x03",
        b"\x03+1.E+0",
        b"\x030.E+0",
        b"\x0301.E1",
        b"\x0310.E1",
        b"\x031E+0",
        b"\x031.e+0",
        b"\x031.0E1",
        b"\x031.E0",
        b"\x031.E-0",
        b"\x031.E01",
        b"\x031.E+1",
        b"\x031.E-",
        b"\x031.E1 ",
        b"\x031.E1\0",
    ] {
        assert_eq!(
            BasicType::Real.from_contents(bytes, bytes.len()).err(),
            Some(invalid)
        );
    }
    for (parts, max, cap, error) in [
        (
            RealParts::Binary {
                negative: false,
                magnitude: &[2],
                exponent: &[0],
            },
            8,
            8,
            invalid,
        ),
        (
            RealParts::Binary {
                negative: false,
                magnitude: &[1],
                exponent: &[0, 1],
            },
            8,
            8,
            invalid,
        ),
        (
            RealParts::Decimal {
                negative: false,
                coefficient: b"10",
                exponent: b"-1",
            },
            8,
            8,
            invalid,
        ),
        (
            RealParts::Decimal {
                negative: false,
                coefficient: b"1",
                exponent: b"00",
            },
            8,
            8,
            invalid,
        ),
        (
            RealParts::Decimal {
                negative: true,
                coefficient: b"1",
                exponent: b"+0",
            },
            6,
            8,
            BasicError::ContentsLimit,
        ),
        (RealParts::MinusZero, 1, 0, BasicError::WorkspaceTooSmall),
    ] {
        let mut stage = [0xa5; 8];
        assert_eq!(
            parts
                .encode(stage.get_mut(..cap).ok_or("capacity")?, max)
                .err(),
            Some(error)
        );
        assert_eq!(stage, [0xa5; 8]);
    }
    Ok(())
}

#[test]
fn all_short_binary_headers_and_magnitudes() {
    // Both signs use the same short and extended exponent length forms.
    for (positive, negative, exponent) in [
        (&b"\x80\x01\x05"[..], &b"\xc0\x01\x05"[..], &b"\x01"[..]),
        (b"\x81\x01\x02\x05", b"\xc1\x01\x02\x05", b"\x01\x02"),
        (
            b"\x82\x01\x02\x03\x05",
            b"\xc2\x01\x02\x03\x05",
            b"\x01\x02\x03",
        ),
        (
            b"\x83\x04\x01\x02\x03\x04\x05",
            b"\xc3\x04\x01\x02\x03\x04\x05",
            b"\x01\x02\x03\x04",
        ),
    ] {
        for (input, negative) in [(positive, false), (negative, true)] {
            assert!(
                super::parse(input)
                    == Ok(RealParts::Binary {
                        negative,
                        exponent,
                        magnitude: b"\x05",
                    })
            );
            assert!(
                input
                    .split_last()
                    .is_some_and(|(_, truncated)| super::parse(truncated).is_err())
            );
        }
    }
    // At exponent zero a three-octet binary encoding has exactly two possible
    // headers. An unsigned one-octet magnitude is normalized iff it is odd.
    for head in 0x80..=0xff {
        for m in 0..=u8::MAX {
            let bytes = [head, 0, m];
            assert_eq!(
                BasicType::Real.from_contents(&bytes, 3).is_ok(),
                matches!(head, 0x80 | 0xc0) && m % 2 == 1
            );
        }
    }
}

#[test]
fn exponent_width_and_magnitude_are_not_machine_limited() -> Result<(), &'static str> {
    let mut stage = [0xa5; 300];
    let exponent = [0x80; 255];
    let magnitude = [0xff; 17];
    let parts = RealParts::Binary {
        negative: false,
        magnitude: &magnitude,
        exponent: &exponent,
    };
    let value = parts.encode(&mut stage, 274).map_err(|_| "encode")?;
    assert_eq!(value.contents().get(..2), Some(&[0x83, 0xff][..]));
    let l = limits().map_err(|_| "limits")?;
    let mut wire = [0xa5; 278];
    value
        .plan::<1>(l)
        .map_err(|_| "plan")?
        .write_exact(&mut wire)
        .map_err(|_| "write")?;
    assert_eq!(wire.get(..4), Some(&[9, 0x82, 1, 0x12][..]));
    assert!(
        BasicType::Real
            .decode_exact::<1>(&wire, l)
            .map_err(|_| "wire")?
            .real_parts()
            .map_err(|_| "parts")?
            == parts
    );
    let mut unchanged = [0xa5; 300];
    let too_wide = RealParts::Binary {
        negative: false,
        magnitude: &[1],
        exponent: &[0x80; 256],
    };
    assert_eq!(
        too_wide.encode(&mut unchanged, 300).err(),
        Some(BasicError::Value(Asn1Error::InvalidReal))
    );
    assert_eq!(unchanged, [0xa5; 300]);
    Ok(())
}
