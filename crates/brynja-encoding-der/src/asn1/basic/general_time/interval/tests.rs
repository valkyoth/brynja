use crate::{BasicError, BasicType::Time};

#[test]
fn interval_shapes_offsets_and_recurrence_limits() {
    for ok in [
        &b"2000-001/2000-002"[..],
        b"1985-04-12/1985-06-25",
        b"R15/P2Y10M15DT10H20M30S",
        b"R/P1Y2M15DT12H/1985-04-12T23:20:50",
        b"R2/1985-04-12T23:20:00/P1Y2M15DT12H",
        b"1985-04-12T12:30:00+02/1985-04-12T13:30:00",
        b"R/12+02/13+03",
        b"12Z/13Z",
        b"R0/P0W",
        b"12.00/13.50",
        b"-10000/+10000",
        b"1900/2000",
        b"12/24",
        b"00/12",
    ] {
        assert_eq!(
            Time.from_contents(ok, ok.len()).map(|v| v.contents()),
            Ok(ok)
        );
    }
    for bad in [
        &b"/"[..],
        b"12/",
        b"/13",
        b"12//13",
        b"12/13/14",
        b"R/",
        b"R",
        b"RR/P1D",
        b"R/R2/P1D",
        b"R2/12",
        b"R1/2001",
        b"R01/P1D",
        b"R+1/P1D",
        b"R1.0/P1D",
        b"R2/P1D/P1D",
        b"1581/1582",
        b"14C/15C",
        b"-0001/0000",
        b"+10000/+100000",
        b"1985-04/1985-102",
        b"2000-01-01/2000-01-02T12",
        b"12/13:00",
        b"12.00/13.5",
        b"12:00/13.00",
        b"00/24",
        b"12Z/13",
        b"12/13Z",
        b"12/13+02",
        b"12+02/13Z",
        b"12+02/13+02",
        b"12+02/13+02:00",
        b"12/P0Y2M",
        b"P1D0M/13",
        b"R1/12/P1,5D",
        b"12/...",
    ] {
        assert!(Time.from_contents(bad, bad.len()).is_err(), "{bad:?}");
    }
    let mut huge = [b'9'; 256];
    huge[0] = b'R';
    huge[252..].copy_from_slice(b"/P1D");
    assert!(Time.from_contents(&huge, 256).is_ok());
    assert_eq!(
        Time.from_contents(&huge, 255).err(),
        Some(BasicError::ContentsLimit)
    );
    huge[251] = b'x';
    assert!(Time.from_contents(&huge, 256).is_err());
}

#[test]
fn every_endpoint_zone_pair_with_and_without_recurrence() -> Result<(), &'static str> {
    // Independent truth table for local, UTC, +00, +02 and -00:30.
    let zones: [&[u8]; 5] = [b"", b"Z", b"+00", b"+02", b"-00:30"];
    let masks = [0b00001u8, 0b00010, 0b11001, 0b10101, 0b01101];
    for prefix in [&b""[..], b"R/", b"R10/"] {
        for (start, mask) in zones.into_iter().zip(masks) {
            for (j, end) in zones.into_iter().enumerate() {
                let mut buf = [0; 32];
                let mut size = 0usize;
                for part in [prefix, b"12", start, b"/13", end] {
                    let next = size + part.len();
                    buf.get_mut(size..next)
                        .ok_or("space")?
                        .copy_from_slice(part);
                    size = next;
                }
                let bytes = buf.get(..size).ok_or("prefix")?;
                assert_eq!(
                    Time.from_contents(bytes, size).is_ok(),
                    mask & (1 << j) != 0,
                    "{bytes:?}"
                );
            }
        }
    }
    Ok(())
}
