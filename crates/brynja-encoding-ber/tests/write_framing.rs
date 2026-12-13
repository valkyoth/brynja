//! Independent BER framing answers, including deliberately non-DER lengths.
use brynja_encoding_ber::{
    BerError, BerFramePlan, BerLimit, BerLimits, EncodeError as Error,
    LengthForm::*,
    TagClass::{self, *},
};

const LIMITS: BerLimits = BerLimits {
    input_bytes: 4096,
    depth: 4,
    nodes: 256,
    work: 4352,
};

#[test]
fn frame_classes_high_tags_and_maximum_width() -> Result<(), Error> {
    for (class, flags) in [
        (Universal, 0),
        (Application, 64),
        (ContextSpecific, 128),
        (Private, 192),
    ] {
        for (number, expected) in [
            (1, &[1][..]),
            (30, &[30]),
            (31, &[31, 31]),
            (127, &[31, 127]),
            (128, &[31, 129, 0]),
            (16383, &[31, 255, 127]),
            (16384, &[31, 129, 128, 0]),
            (
                u64::MAX,
                &[31, 129, 255, 255, 255, 255, 255, 255, 255, 255, 127],
            ),
        ] {
            for constructed in [false, true] {
                let plan =
                    BerFramePlan::<4>::measure(class, number, constructed, 0, Definite, LIMITS)?;
                let mut out = vec![0xaa; plan.encoded_len()];
                plan.write_exact(&[], &mut out)?;
                let mut answer = expected.to_vec();
                *answer.first_mut().ok_or(Error::Workspace)? |=
                    flags | if constructed { 32 } else { 0 };
                answer.push(0);
                assert_eq!(out, answer);
            }
        }
        let zero = BerFramePlan::<4>::measure(class, 0, false, 0, Definite, LIMITS);
        if class == TagClass::Universal {
            assert_eq!(zero.err(), Some(Error::Framing(BerError::EndOfContents)));
        } else {
            let mut out = [0; 2];
            zero?.write_exact(&[], &mut out)?;
            assert_eq!(out, [flags, 0]);
        }
    }
    let widest = BerFramePlan::<4>::measure(Private, u64::MAX, true, 0, Long(126), LIMITS)?;
    let mut out = [7; 138];
    widest.write_exact(&[], &mut out)?;
    let (header, digits) = out.split_at_checked(12).ok_or(Error::Workspace)?;
    assert_eq!(
        header,
        [255, 129, 255, 255, 255, 255, 255, 255, 255, 255, 127, 254]
    );
    assert_eq!(digits, [0; 126]);
    Ok(())
}

#[test]
fn frame_short_minimal_and_padded_lengths() -> Result<(), Error> {
    for (n, digits) in [
        (0, &[0][..]),
        (1, &[1]),
        (127, &[127]),
        (128, &[129, 128]),
        (255, &[129, 255]),
        (256, &[130, 1, 0]),
        (257, &[130, 1, 1]),
        (1024, &[130, 4, 0]),
    ] {
        let body = vec![0xab; n];
        let plan = BerFramePlan::<4>::measure(Universal, 4, false, n, Definite, LIMITS)?;
        let mut out = vec![0; plan.encoded_len()];
        plan.write_exact(&body, &mut out)?;
        assert_eq!(out, [&[4][..], digits, &body].concat());
    }
    for width in 1..=126 {
        let plan = BerFramePlan::<4>::measure(Universal, 4, false, 1, Long(width), LIMITS)?;
        let mut out = vec![99; plan.encoded_len()];
        plan.write_exact(&[0x91], &mut out)?;
        let mut answer = vec![4, 128 | width];
        answer.extend((1..width).map(|_| 0));
        answer.extend([1, 0x91]);
        assert_eq!(out, answer);
    }
    for (n, width) in [(0, 0), (256, 1), (0, 127), (0, 255)] {
        assert_eq!(
            BerFramePlan::<4>::measure(Universal, 4, false, n, Long(width), LIMITS).err(),
            Some(Error::LengthWidth)
        );
    }
    assert_eq!(
        BerFramePlan::<4>::measure(Universal, 4, false, 0, Indefinite, LIMITS).err(),
        Some(Error::Framing(BerError::IndefinitePrimitive))
    );
    Ok(())
}

#[test]
fn frame_mixed_nesting_and_exact_destination() -> Result<(), Error> {
    let children = b"\x30\x80\x04\x02\0\0\0\0\x31\x00";
    for (form, head, tail) in [
        (Indefinite, &[0x30, 128][..], &[0, 0][..]),
        (Definite, &[0x30, 10], &[]),
        (Long(2), &[0x30, 130, 0, 10], &[]),
    ] {
        let plan = BerFramePlan::<4>::measure(Universal, 16, true, children.len(), form, LIMITS)?;
        let exact = plan.encoded_len();
        let mut out = vec![0xaa; exact];
        plan.write_exact(children, &mut out)?;
        assert_eq!(out, [head, children, tail].concat());
        for len in [exact.saturating_sub(1), exact.saturating_add(1)] {
            let mut guard = vec![0xa5; len];
            assert_eq!(
                plan.write_exact(children, &mut guard),
                Err(Error::DestinationLength)
            );
            assert_eq!(guard, vec![0xa5; len]);
        }
        assert_eq!(plan.write_exact(&[], &mut out), Err(Error::ContentsLength));
        assert_eq!(out, [head, children, tail].concat());
        for malformed in [
            &b"\x30\x80"[..],
            b"\0\0",
            b"\x04\x01",
            b"\x04\x80\0\0",
            b"\x30\x01\x05\0",
        ] {
            let p = BerFramePlan::<4>::measure(Universal, 16, true, malformed.len(), form, LIMITS)?;
            let mut guard = vec![9; p.encoded_len()];
            assert!(p.write_exact(malformed, &mut guard).is_err());
            assert_eq!(guard, vec![9; p.encoded_len()]);
        }
    }
    Ok(())
}

#[test]
fn frame_overflow_and_exact_resource_limits() -> Result<(), Error> {
    let exact = BerLimits {
        depth: 2,
        nodes: 3,
        input_bytes: 8,
        work: 11,
    };
    let children = b"\x30\x02\x05\0";
    let measure = |limits| BerFramePlan::<2>::measure(Universal, 16, true, 4, Indefinite, limits);
    let mut out = [0; 8];
    measure(exact)?.write_exact(children, &mut out)?;
    assert_eq!(out, b"\x30\x80\x30\x02\x05\0\0\0"[..]);
    for (limits, what) in [
        (BerLimits { depth: 1, ..exact }, BerLimit::Depth),
        (BerLimits { nodes: 2, ..exact }, BerLimit::Nodes),
        (
            BerLimits {
                input_bytes: 7,
                ..exact
            },
            BerLimit::InputBytes,
        ),
        (BerLimits { work: 10, ..exact }, BerLimit::Work),
    ] {
        let mut dst = [9; 8];
        assert_eq!(
            measure(limits).and_then(|p| p.write_exact(children, &mut dst)),
            Err(Error::Framing(BerError::Limit(what)))
        );
        assert_eq!(dst, [9; 8]);
    }
    assert_eq!(
        measure(LIMITS).err(),
        Some(Error::Framing(BerError::StackTooSmall))
    );
    for form in [Definite, Long(126), Indefinite] {
        assert_eq!(
            BerFramePlan::<4>::measure(Private, u64::MAX, true, usize::MAX, form, LIMITS).err(),
            Some(Error::Framing(BerError::Limit(BerLimit::Length)))
        );
    }
    Ok(())
}
