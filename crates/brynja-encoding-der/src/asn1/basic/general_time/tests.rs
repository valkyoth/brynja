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
        b"1528",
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
        b"P1D/12",
        b"R/P1D",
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
