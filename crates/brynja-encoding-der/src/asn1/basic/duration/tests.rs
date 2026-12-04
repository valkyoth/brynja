use crate::{Asn1Error, BasicError, BasicType, BasicValue, DerLimits};
use BasicType::Duration;

#[test]
fn x680_duration_accuracy_and_literal_der() -> Result<(), &'static str> {
    let l = (|| {
        DerLimits::builder()
            .input_bytes(64)?
            .depth(1)?
            .nodes(1)?
            .children(1)?
            .identifier_octets(2)?
            .length_octets(1)?
            .value_bytes(60)?
            .work(64)?
            .build()
    })()
    .map_err(|_| "limits")?;
    for (notation, wire) in [
        (&b"P0Y29M"[..], &b"\x1f\x22\x0329M"[..]),
        (b"P29M0D", b"\x1f\x22\x0529M0D"),
        (b"P0Y29M0DT0H0M0S", b"\x1f\x22\x0629MT0S"),
        (b"P29MT0,00H", b"\x1f\x22\x0929MT0.00H"),
        (b"P0Y29M0DT0H0,00M", b"\x1f\x22\x0929MT0.00M"),
        (b"P29MT0.000S", b"\x1f\x22\x0a29MT0.000S"),
        (b"P0YT0M", b"\x1f\x22\x03T0M"),
        (b"P0.50W", b"\x1f\x22\x050.50W"),
        (b"PT90M", b"\x1f\x22\x04T90M"),
        (b"P1Y2M3DT4H5M6S", b"\x1f\x22\x0d1Y2M3DT4H5M6S"),
    ] {
        let expected = Duration.decode_exact::<1>(wire, l).map_err(|_| "decode")?;
        let mut stage = [0xa5; 32];
        let value = BasicValue::duration_from_notation(notation, notation.len(), &mut stage)
            .map_err(|_| "notation")?;
        assert_eq!(
            (value.kind(), value.contents()),
            (Duration, expected.contents())
        );
        let plan = value.plan::<1>(l).map_err(|_| "plan")?;
        let mut out = [0xa5; 32];
        assert!(plan.write_exact(&mut out).is_err());
        assert_eq!(out, [0xa5; 32]);
        let dest = out.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(dest).map_err(|_| "commit")?;
        assert_eq!(dest, wire);
        assert!(
            stage
                .get(expected.contents().len()..)
                .ok_or("tail")?
                .iter()
                .all(|&b| b == 0xa5)
        );
    }
    Ok(())
}

#[test]
fn strict_wire_unbounded_digits_and_atomic_errors() -> Result<(), &'static str> {
    let invalid = BasicError::Value(Asn1Error::InvalidTime);
    for bytes in [
        &b""[..],
        b"P1Y",
        b"0Y1D",
        b"1YT0M2S",
        b"T0H0S",
        b"1,20W",
        b"T",
        b"1DT",
        b"1DTT1H",
        b"2W1D",
        b"1D2W",
        b"T1W",
        b"1Y2Y",
        b"1D2M",
        b"T2S1M",
        b"1H",
        b"3S",
        b"T1D",
        b"01D",
        b".1D",
        b"0.D",
        b"1.0Y2D",
        b"0.0YT1H",
        b"1.2.3D",
        b"T-1S",
        b"+1D",
        b"1 D",
        b"1d",
        b"1D\0",
        b"\xffD",
    ] {
        assert_eq!(Duration.from_contents(bytes, 64).err(), Some(invalid));
    }
    let mut sentinel = [0xa5; 16];
    for (text, max, cap, error) in [
        (&b"P1Y0MT5M01S"[..], 32, 16, invalid),
        (b"P1Y2W", 32, 16, invalid),
        (b"P0Y", 2, 16, BasicError::ContentsLimit),
        (b"P1YT0H0.50M", 32, 7, BasicError::WorkspaceTooSmall),
        (b"1D", 32, 16, invalid),
        (b"P", 32, 16, invalid),
        (b"P1.0DT0H", 32, 16, invalid),
    ] {
        assert_eq!(
            BasicValue::duration_from_notation(text, max, sentinel.get_mut(..cap).ok_or("cap")?)
                .err(),
            Some(error)
        );
        assert_eq!(sentinel, [0xa5; 16]);
    }
    let mut huge = [b'9'; 192];
    *huge.first_mut().ok_or("start")? = b'P';
    *huge.last_mut().ok_or("end")? = b'Y';
    let mut stage = [0; 191];
    let value = BasicValue::duration_from_notation(&huge, 192, &mut stage).map_err(|_| "wide")?;
    assert_eq!(value.contents(), huge.get(1..).ok_or("body")?);
    Ok(())
}

#[test]
fn all_component_subsets_and_zero_placements() -> Result<(), &'static str> {
    // Independent construction: remove zero-valued positions except the last
    // occupied one, then insert T at the first remaining clock position.
    for mask in 1u8..64 {
        for zero in 0u8..64 {
            if zero & !mask != 0 {
                continue;
            }
            let mut raw = [0; 16];
            let mut canonical = [0; 16];
            fn build(
                out: &mut [u8],
                mask: u8,
                zero: u8,
                notation: bool,
            ) -> Result<&[u8], &'static str> {
                let mut slots = out.iter_mut();
                if notation {
                    *slots.next().ok_or("P")? = b'P';
                }
                let mut time = false;
                for (i, &unit) in b"YMDHMS".iter().enumerate() {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    if i >= 3 && !time {
                        *slots.next().ok_or("T")? = b'T';
                        time = true;
                    }
                    *slots.next().ok_or("digit")? = if zero & (1 << i) == 0 { b'1' } else { b'0' };
                    *slots.next().ok_or("unit")? = unit;
                }
                let unused = slots.len();
                out.get(..out.len().saturating_sub(unused)).ok_or("prefix")
            }
            let last = 1u8 << (7 - mask.leading_zeros());
            let expected = build(&mut canonical, mask & (!zero | last), zero, false)?;
            let text = build(&mut raw, mask, zero, true)?;
            let body = text.get(1..).ok_or("body")?;
            let mut stage = [0; 16];
            let value =
                BasicValue::duration_from_notation(text, 16, &mut stage).map_err(|_| "parse")?;
            assert_eq!(value.contents(), expected);
            assert_eq!(Duration.from_contents(body, 16).is_ok(), body == expected);
            assert!(Duration.from_contents(expected, 16).is_ok());
        }
    }
    Ok(())
}
