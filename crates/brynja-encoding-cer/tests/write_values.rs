//! Canonical output examples. All answer bytes are independent of the writer.
use brynja_encoding_cer::{
    BasicType::{self, *},
    CerError, CerLimit, CerLimits, DecodeError, DecodeLimits, EncodeError as E, Real as Parts,
    TagClass::{self, ContextSpecific as C},
    raw::FramePlan,
    schema::{Input, Schema, Slot, Workspace},
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: CerLimits {
        input_bytes: 8192,
        depth: 8,
        nodes: 100,
        work: 8292,
    },
    value_bytes: 4096,
    work: 40000,
};

fn exact(kind: BasicType, input: Input<'_>, expected: &[u8]) -> Result<(), E> {
    let n = kind.encoded_len::<8>(input, LIMITS)?;
    assert_eq!(n, expected.len());
    let mut stage = vec![0x55; n];
    let mut scratch = vec![0; n];
    let value = kind.prepare::<8>(input, LIMITS, &mut stage, &mut scratch)?;
    assert_eq!(value.encoded(), expected);
    let mut output = vec![0x55; n];
    assert_eq!(
        value.write_exact(output.get_mut(1..).ok_or(E::Workspace)?),
        Err(E::DestinationLength)
    );
    assert!(output.iter().all(|&b| b == 0x55));
    value.write_exact(&mut output)?;
    assert_eq!(output, expected);
    Ok(())
}

#[test]
fn minimal_headers_and_atomic_framing() -> Result<(), E> {
    // Universal types require a typed writer, even for short values.
    for (number, constructed, size) in [
        (2, true, 3),
        (4, false, 2000),
        (4, true, 6),
        (2, false, 1),
        (16, true, 0),
        (31, false, 8),
        (u64::MAX, false, 0),
    ] {
        assert_eq!(
            FramePlan::<8>::measure(
                TagClass::Universal,
                number,
                constructed,
                size,
                LIMITS.framing
            )
            .err(),
            Some(E::Validation(DecodeError::Tag))
        );
    }
    let plan = FramePlan::<8>::measure(TagClass::Private, u64::MAX, false, 128, LIMITS.framing)?;
    let mut out = [0x55; 141];
    assert_eq!(plan.encoded_len(), out.len());
    assert_eq!(
        plan.write_exact(&[0; 127], &mut out),
        Err(E::ContentsLength)
    );
    assert_eq!(out, [0x55; 141]);
    plan.write_exact(&[7; 128], &mut out)?;
    assert_eq!(
        out.as_slice(),
        [&[0xdf, 0x81][..], &[0xff; 8], &[0x7f, 0x81, 128], &[7; 128]].concat()
    );
    let p = FramePlan::<8>::measure(C, 31, true, 2, LIMITS.framing)?;
    let mut dst = [0x55; 7];
    for bad in [[0, 0], [4, 2], [0x30, 0]] {
        assert!(p.write_exact(&bad, &mut dst).is_err());
        assert_eq!(dst, [0x55; 7]);
    }
    p.write_exact(&[5, 0], &mut dst)?;
    assert_eq!(dst, [0xbf, 31, 128, 5, 0, 0, 0]);
    assert_eq!(
        FramePlan::<8>::measure(C, 0, true, usize::MAX, LIMITS.framing).err(),
        Some(E::Framing(CerError::Limit(CerLimit::Length)))
    );
    Ok(())
}

#[test]
fn integer_and_oid_constructors_preserve_width() -> Result<(), E> {
    let mut scratch = [0x55; 11];
    exact(Boolean, Input::boolean(false), &[1, 1, 0])?;
    exact(Boolean, Input::boolean(true), &[1, 1, 255])?;
    exact(Null, Input::Primitive(&[]), &[5, 0])?;
    exact(Integer, Input::signed(&[255, 255, 128])?, &[2, 1, 128])?;
    exact(Enumerated, Input::signed(&[0, 0, 128])?, &[10, 2, 0, 128])?;
    exact(Integer, Input::unsigned(&[0, 0, 0], &mut [])?, &[2, 1, 0])?;
    exact(
        Integer,
        Input::unsigned(&[0, 0, 255], &mut scratch)?,
        &[2, 2, 0, 255],
    )?;
    assert_eq!(scratch.get(2..), Some(&[0x55; 9][..]));
    assert_eq!(Input::unsigned(&[255], &mut [0]).err(), Some(E::Workspace));
    assert!(Input::signed(&[]).is_err());
    exact(
        ObjectIdentifier,
        Input::oid(&[1, 2, 840], &mut scratch)?,
        &[6, 3, 42, 134, 72],
    )?;
    exact(
        RelativeOid,
        Input::relative_oid(&[0, 127, 128], &mut scratch)?,
        &[13, 4, 0, 127, 129, 0],
    )?;
    // 80 + (2^64 - 1) = 2 * 128^9 + 79.
    exact(
        ObjectIdentifier,
        Input::oid(&[2, u64::MAX], &mut scratch)?,
        &[6, 10, 130, 128, 128, 128, 128, 128, 128, 128, 128, 79],
    )?;
    for bad in [&[][..], &[1], &[1, 40], &[3, 0]] {
        assert!(Input::oid(bad, &mut scratch).is_err());
    }
    assert!(Input::relative_oid(&[], &mut scratch).is_err());
    assert_eq!(Input::oid(&[2, 48], &mut [0]).err(), Some(E::Workspace));
    // A numeric payload must never acquire string fragments.
    let large = [1; 1001];
    exact(
        Integer,
        Input::Primitive(&large),
        &[&[2, 130, 3, 233][..], &large].concat(),
    )?;
    Ok(())
}

#[test]
fn exact_real_parts_and_bad_alternate_spellings() -> Result<(), E> {
    let mut scratch = [0; 16];
    for (parts, wire) in [
        (Parts::PlusZero, &[9, 0][..]),
        (Parts::MinusZero, &[9, 1, 67]),
        (Parts::PlusInfinity, &[9, 1, 64]),
        (Parts::MinusInfinity, &[9, 1, 65]),
        (Parts::NotANumber, &[9, 1, 66]),
        (
            Parts::Binary {
                negative: true,
                magnitude: &[3],
                exponent: &[254],
            },
            &[9, 3, 192, 254, 3],
        ),
        (
            Parts::Binary {
                negative: false,
                magnitude: &[1],
                exponent: &[0, 128],
            },
            &[9, 4, 129, 0, 128, 1],
        ),
        (
            Parts::Binary {
                negative: false,
                magnitude: &[255],
                exponent: &[0, 128, 0, 0],
            },
            &[9, 7, 131, 4, 0, 128, 0, 0, 255],
        ),
        (
            Parts::Decimal {
                negative: true,
                coefficient: b"75",
                exponent: b"-2",
            },
            b"\x09\x08\x03-75.E-2",
        ),
    ] {
        exact(Real, parts.encode(&mut scratch)?, wire)?;
    }
    for bad in [
        Parts::Binary {
            negative: false,
            magnitude: &[2],
            exponent: &[0],
        },
        Parts::Binary {
            negative: false,
            magnitude: &[3],
            exponent: &[0, 0],
        },
        Parts::Binary {
            negative: false,
            magnitude: &[3],
            exponent: &[0; 256],
        },
        Parts::Decimal {
            negative: false,
            coefficient: b"-75",
            exponent: b"-2",
        },
        Parts::Decimal {
            negative: true,
            coefficient: b"10",
            exponent: b"+0",
        },
    ] {
        assert_eq!(
            bad.encode(&mut scratch).err(),
            Some(E::Validation(DecodeError::Contents))
        );
    }
    Ok(())
}

#[test]
fn bit_counts_named_shortening_and_limits() -> Result<(), E> {
    let named = Schema::named_bits(9);
    for (data, wire) in [
        (&[0, 0][..], &[3, 1, 0][..]),
        (&[0, 128, 0], &[3, 3, 7, 0, 128]),
    ] {
        let input = Input::named_bits(data)?;
        let mut stage = [0x55; 6];
        let mut slots = [Slot::EMPTY];
        let doc =
            named.prepare::<8>(input, LIMITS, &mut stage, Workspace::from_slots(&mut slots))?;
        assert_eq!(doc.encoded(), wire);
    }
    for unused in 0..=7 {
        for last in 0..=u8::MAX {
            assert_eq!(
                Input::bits(&[last], unused).is_ok(),
                last.is_multiple_of(1u8 << unused)
            );
        }
    }
    assert!(Input::bits(&[], 1).is_err());
    assert!(Input::bits(&[0], 8).is_err());
    assert!(
        OctetString
            .encoded_len::<8>(Input::bits(&[], 0)?, LIMITS)
            .is_err()
    );
    let plain = Input::Primitive(&[0; 1001]);
    let exact = CerLimits {
        input_bytes: 1011,
        depth: 1,
        nodes: 3,
        work: 1014,
    };
    for (framing, reason) in [
        (
            CerLimits {
                input_bytes: 1010,
                ..exact
            },
            CerLimit::InputBytes,
        ),
        (CerLimits { depth: 0, ..exact }, CerLimit::Depth),
        (CerLimits { nodes: 2, ..exact }, CerLimit::Nodes),
        (
            CerLimits {
                work: 1013,
                ..exact
            },
            CerLimit::Work,
        ),
    ] {
        assert_eq!(
            OctetString.encoded_len::<1>(plain, DecodeLimits { framing, ..LIMITS }),
            Err(E::Framing(CerError::Limit(reason)))
        );
    }
    let limits = DecodeLimits {
        framing: exact,
        value_bytes: 1001,
        work: 2003,
    };
    assert_eq!(
        OctetString.encoded_len::<0>(plain, limits),
        Err(E::Framing(CerError::StackTooSmall))
    );
    assert_eq!(
        OctetString.encoded_len::<1>(
            plain,
            DecodeLimits {
                value_bytes: 1000,
                ..limits
            }
        ),
        Err(E::Validation(DecodeError::ValueLimit))
    );
    let mut stage = [0x55; 1011];
    let mut scratch = [0; 1001];
    let short = stage.get_mut(..1010).ok_or(E::Workspace)?;
    assert_eq!(
        OctetString
            .prepare::<1>(plain, limits, short, &mut scratch)
            .err(),
        Some(E::Workspace)
    );
    assert_eq!(stage, [0x55; 1011]);
    assert_eq!(
        OctetString
            .prepare::<1>(plain, limits, &mut stage, &mut [0; 1000])
            .err(),
        Some(E::Validation(DecodeError::Workspace))
    );
    assert_eq!(
        OctetString
            .prepare::<1>(
                plain,
                DecodeLimits {
                    work: 2002,
                    ..limits
                },
                &mut stage,
                &mut scratch
            )
            .err(),
        Some(E::Validation(DecodeError::Work))
    );
    assert_eq!(
        OctetString
            .prepare::<1>(plain, limits, &mut stage, &mut scratch)?
            .encoded()
            .len(),
        1011
    );
    Ok(())
}
