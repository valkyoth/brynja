use crate::{BasicType, DerLimits};
use BasicType::Time;

#[test]
fn clock_and_duration_wire_examples() -> Result<(), &'static str> {
    let limits = (|| {
        DerLimits::builder()
            .input_bytes(64)?
            .depth(1)?
            .nodes(1)?
            .children(1)?
            .identifier_octets(2)?
            .length_octets(1)?
            .value_bytes(62)?
            .work(64)?
            .build()
    })()
    .map_err(|_| "limits")?;
    for (wire, contents) in [
        (&b"\x0e\x0515:28"[..], &b"15:28"[..]),
        (b"\x0e\x0a15:27:35.5", b"15:27:35.5"),
        (b"\x0e\x0923:20:30Z", b"23:20:30Z"),
        (b"\x0e\x0323Z", b"23Z"),
        (b"\x0e\x0b15:27:46+01", b"15:27:46+01"),
        (b"\x0e\x0b15:27:46-05", b"15:27:46-05"),
        (b"\x0e\x0b24:00.00+00", b"24:00.00+00"),
        (b"\x0e\x0aP29MT0.00M", b"P29MT0.00M"),
        (b"\x0e\x0319C", b"19C"),
        (b"\x0e\x041528", b"1528"), // A proleptic year, not a compact clock.
        (b"\x0e\x071985-04", b"1985-04"),
        (b"\x0e\x081985-W15", b"1985-W15"),
        (b"\x0e\x0c+11985-04-12", b"+11985-04-12"),
        (b"\x0e\x0b-0002-04-12", b"-0002-04-12"),
        (b"\x0e\x121985-102T23:50:30Z", b"1985-102T23:50:30Z"),
        (b"\x0e\x131985-W14-5T23:50:30", b"1985-W14-5T23:50:30"),
        (b"\x0e\x102000-02-29T24:00", b"2000-02-29T24:00"),
        (b"\x0e\x0512/13", b"12/13"),
        (b"\x0e\x0612/P1D", b"12/P1D"),
        (b"\x0e\x06P1D/12", b"P1D/12"),
        (b"\x0e\x05R/P1D", b"R/P1D"),
        (b"\x0e\x0aR12/12/P1D", b"R12/12/P1D"),
    ] {
        let value = Time.decode_exact::<1>(wire, limits).map_err(|_| "decode")?;
        assert_eq!(value.contents(), contents);
        assert!(
            BasicType::TimeOfDay
                .decode_exact::<1>(wire, limits)
                .is_err()
        );
        assert!(BasicType::Duration.decode_exact::<1>(wire, limits).is_err());
        let plan = Time
            .from_contents(contents, contents.len())
            .map_err(|_| "contents")?
            .plan::<1>(limits)
            .map_err(|_| "plan")?;
        let mut dest = [0xa5; 32];
        assert!(plan.write_exact(&mut dest).is_err());
        assert_eq!(dest, [0xa5; 32]);
        let out = dest.get_mut(..wire.len()).ok_or("size")?;
        plan.write_exact(out).map_err(|_| "write")?;
        assert_eq!(out, wire);
    }
    Ok(())
}

#[test]
fn date_precision_signs_and_calendar_boundaries() {
    for ok in [
        &b"00C"[..],
        b"-01C",
        b"+100C",
        b"-100C",
        b"0000-02-29",
        b"-0004-366",
        b"2004-W53-7",
        b"2020-W53",
        b"2019-W01",
        b"9999-365",
        b"2020-001T23.0Z",
        b"-0001-12-31T12-00:30",
        b"+10000000000000000000000000000000000400-366",
    ] {
        assert!(Time.from_contents(ok, ok.len()).is_ok(), "{ok:?}");
    }
    for bad in [
        &b"1C"[..],
        b"100C",
        b"+00C",
        b"-00C",
        b"+010C",
        b"00000",
        b"+00001",
        b"-0000",
        b"+2000",
        b"-00000",
        b"10000-12-31",
        b"+12x45-01",
        b"2021-W53",
        b"2020-W00",
        b"2020-W54-1",
        b"2020-W53-0",
        b"2020-W53-8",
        b"1900-366",
        b"2000-367",
        b"2000-000",
        b"2000-00",
        b"2000-13",
        b"2000-04-31",
        b"1900-02-29",
        b"2000-W1",
        b"2000-1-01",
        b"19CT12",
        b"2000T12",
        b"2000-02T12",
        b"2000-W01T12",
        b"2000-001T",
        b"2000-001TT12",
        b"2000-001T24:01",
        b"2000-001Z",
        b"2000-001/2000-02",
    ] {
        assert!(Time.from_contents(bad, bad.len()).is_err(), "{bad:?}");
    }
}

#[test]
fn gregorian_cycle_matches_independent_reference() -> Result<(), &'static str> {
    // Same 400 residues in four year notations. The expected signature is from
    // Python datetime for 2000..2400: December 31 ordinal and December 28 ISO week.
    for (prefix, width, base, negative) in [
        (&b""[..], 4, 0u16, false),
        (&b"-"[..], 4, 400, true),
        (&b"+"[..], 5, 10000, false),
        (&b"-"[..], 5, 10400, true),
    ] {
        let mut signature = 0xcbf29ce484222325u64;
        for r in 0..400 {
            let mut n = if negative { base - r } else { base + r };
            let mut buf = [0; 16];
            let (sign, rest) = buf.split_at_mut(prefix.len());
            sign.copy_from_slice(prefix);
            let (digits, _) = rest.split_at_mut(width);
            for b in digits.iter_mut().rev() {
                *b = b'0' + u8::try_from(n % 10).map_err(|_| "digit")?;
                n /= 10;
            }
            let mut accepts = |suffix: &[u8]| -> Result<bool, &'static str> {
                let end = width + prefix.len();
                buf.get_mut(end..end + suffix.len())
                    .ok_or("space")?
                    .copy_from_slice(suffix);
                Ok(Time
                    .from_contents(buf.get(..end + suffix.len()).ok_or("prefix")?, 16)
                    .is_ok())
            };
            let leap = accepts(b"-366")?;
            assert_eq!(leap, accepts(b"-02-29")?);
            let flag = u64::from(leap) * 2 + u64::from(accepts(b"-W53-7")?);
            signature = (signature ^ flag).wrapping_mul(0x100000001b3);
        }
        assert_eq!(signature, 0xe09f9a2553111da4);
    }
    Ok(())
}

#[test]
fn all_month_edges_match_calendar_ordinal_and_week_reference() -> Result<(), &'static str> {
    use super::date::{self, Edge};
    // Independent Python datetime.date, Jan 1 + timedelta and fromisocalendar
    // for 2000..2399 in the loop order below. 1 = first, 2 = last,
    // 0 = interior, 3 = nonexistent. Include every possible month, week
    // and ordinal slot, not just dates which the production code accepts.
    fn decimal(digits: &mut [u8], mut n: u16) -> Result<(), &'static str> {
        for b in digits.iter_mut().rev() {
            *b = b'0' + u8::try_from(n % 10).map_err(|_| "digit")?;
            n /= 10;
        }
        Ok(())
    }
    for (width, size, expected) in [
        (31, 372, 0xcded9677dcc098d4),
        (0, 366, 0xe917279c48214f24),
        (7, 371, 0xdfa5cd8c5f7fa548),
    ] {
        let mut signature = 0xcbf29ce484222325u64;
        let mut counts = [0u32; 4];
        for y in 2000..2400 {
            let mut buf = *b"2000-00-00";
            decimal(&mut buf[..4], y)?;
            for i in 0..size {
                let text = if width == 0 {
                    decimal(&mut buf[5..8], i + 1)?;
                    &buf[..8]
                } else if width == 7 {
                    buf[5] = b'W';
                    decimal(&mut buf[6..8], i / width + 1)?;
                    buf[8] = b'-';
                    decimal(&mut buf[9..], i % width + 1)?;
                    &buf[..]
                } else {
                    decimal(&mut buf[5..7], i / width + 1)?;
                    decimal(&mut buf[8..], i % width + 1)?;
                    &buf[..]
                };
                let flag = match date::parse(text).map(|d| d.edge) {
                    Some(Edge::Other) => 0u8,
                    Some(Edge::First) => 1,
                    Some(Edge::Last) => 2,
                    None => 3,
                };
                *counts.get_mut(usize::from(flag)).ok_or("flag")? += 1;
                signature = (signature ^ u64::from(flag)).wrapping_mul(0x100000001b3);
            }
        }
        assert_eq!(&counts[..3], &[136497, 4800, 4800]);
        assert_eq!(signature, expected);
    }
    Ok(())
}

#[test]
fn precision_and_noncanonical_spellings() {
    for ok in [
        &b"00"[..],
        b"24",
        b"24.000Z",
        b"00.000",
        b"10:59.50",
        b"23:59:60.5Z",
        b"12-00:01",
        b"12+00",
        b"12+15",
        b"12-15",
        b"P0W",
        b"PT0.00M",
    ] {
        assert_eq!(
            Time.from_contents(ok, ok.len()).map(|v| v.contents()),
            Ok(ok)
        );
        assert!(Time.from_contents(ok, ok.len() - 1).is_err());
    }
    for bad in [
        &b""[..],
        b"T15:28",
        b"152800",
        b"1",
        b"25",
        b"24.001",
        b"24:01",
        b"24:00:60",
        b"24:00:00.1",
        b"15:60",
        b"15:59:61",
        b"15.5:30",
        b"15:30.",
        b"15,5",
        b"15.1.0",
        b"12+00:00",
        b"12-00",
        b"12+01:00",
        b"12+16",
        b"12+15:01",
        b"12-15:01",
        b"12+01:60",
        b"12+0130",
        b"12z",
        b"12ZZ",
        b"12Z+02",
        b"12+00Z",
        b"12\xff",
        b"29MT0.00M",
        b"P0Y1D",
        b"PT0,5S",
        b"P1D/P1D",
        b"R/P1D/",
    ] {
        assert!(Time.from_contents(bad, bad.len()).is_err(), "{bad:?}");
    }
}

#[test]
fn all_short_and_extended_offset_spellings() {
    // Generate every pair of two-digit fields, including invalid minutes,
    // so the test also excludes values like +00:99 rather than carrying them.
    for sign in *b"-+" {
        for h in 0u8..100 {
            let short = [b'1', b'2', sign, b'0' + h / 10, b'0' + h % 10];
            assert_eq!(
                Time.from_contents(&short, 5).is_ok(),
                h <= 15 && (sign == b'+' || h != 0)
            );
            for m in 0u8..100 {
                let full = [
                    b'1',
                    b'2',
                    sign,
                    b'0' + h / 10,
                    b'0' + h % 10,
                    b':',
                    b'0' + m / 10,
                    b'0' + m % 10,
                ];
                assert_eq!(
                    Time.from_contents(&full, 8).is_ok(),
                    h < 15 && (1..60).contains(&m)
                );
            }
        }
    }
}
