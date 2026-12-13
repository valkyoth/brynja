//! BER temporal forms, including the restricted VisibleString aliases.
use brynja_encoding_ber::{
    BasicType::{self, *},
    BerLimits, DecodeError as Error, DecodeLimits,
};
const LIMITS: DecodeLimits = DecodeLimits {
    framing: BerLimits {
        input_bytes: 4096,
        depth: 8,
        nodes: 256,
        work: 8192,
    },
    value_bytes: 2048,
    work: 16384,
};

fn cases(kind: BasicType, yes: &[&[u8]], no: &[&[u8]]) -> Result<(), Error> {
    let n = u8::try_from(kind.tag()).map_err(|_| Error::Range)?;
    for (group, good) in [(yes, true), (no, false)] {
        for &bytes in group {
            let mut wire = if n < 31 { vec![n] } else { vec![31, n] };
            wire.extend([0x81, u8::try_from(bytes.len()).map_err(|_| Error::Range)?]);
            wire.extend(bytes);
            let result = kind.decode_exact::<8>(&wire, LIMITS, &mut []);
            if good {
                let v = result?;
                assert_eq!(v.payload(), bytes);
                assert_eq!(v.encoded(), wire);
            } else {
                assert_eq!(result.err(), Some(Error::Contents), "{kind:?}: {bytes:?}");
            }
        }
    }
    Ok(())
}
#[test]
fn legacy_clocks_offsets_precision_and_calendar() -> Result<(), Error> {
    cases(
        UtcTime,
        &[
            b"8201021200Z",
            b"8201020700-0500",
            b"000229235959+0000",
            b"000229235959-0000",
            b"991231000000Z",
        ],
        &[
            b"8201021200",
            b"82010207Z",
            b"2502291200Z",
            b"2412312400Z",
            b"241231235960Z",
            b"2412312359+24",
            b"2412312359+2460",
            b"2412312359-050",
            b"2412312359+2400",
        ],
    )?;
    cases(
        GeneralizedTime,
        &[
            b"19851106210627.3",
            b"19851106210627.3Z",
            b"19851106210627.3-0500",
            b"198511062106.456",
            b"1985110621,141590",
            b"2024022900Z",
            b"20240229000000,0+01",
            b"20240229123460",
            b"20161231235960Z",
            b"20170101005960+01",
            b"199912312300-08",
        ],
        &[
            b"19851106",
            b"198511060",
            b"1985110621.",
            b"198511062106+04:00",
            b"202402292401",
            b"2024022924",
            b"2024022924Z",
            b"202402292400",
            b"20240229240000Z",
            b"20240229240000,0+01",
            b"2024022924.000-0500",
            b"2024022915-0000",
            b"2024023021Z",
            b"2024123124.1",
            b"20240101120060Z",
            b"202401012300Z1",
            b"2000010112Z00",
            b"2024022915-00",
            b"2024022915+0760",
        ],
    )
}

#[test]
fn time_intervals_and_noncanonical_spellings() -> Result<(), Error> {
    cases(
        Time,
        &[
            b"2024-W09-4",
            b"2024-060",
            b"2024-02-29T13:00:00,80+01:00",
            b"17:00+02:00/18:00+02:00",
            b"17:00+02/18:00",
            b"17:00+02/18:00+03",
            b"17:00+02/18:00+00",
            b"R3/P0Y2M",
            b"R/2024-02-29/P0DT1,0H",
            b"P2W/2024-01-31",
            b"+10000-01-01",
            b"2020-W53-4T23:59:60Z",
            b"2016-12-31T23:59:60Z",
        ],
        &[
            b"2023-366",
            b"2023-02-29",
            b"2024-W53-1",
            b"12:60",
            b"12,0:15",
            b"00:12-00",
            b"01:00+15:01",
            b"R3/2024",
            b"R/2024-02/2024-01-01",
            b"01/02:00",
            b"P1D/P1D",
            b"2023-01-01T23:59:60Z",
            b"01:00Z/02:00+01",
            b"17:00+02/18:00Z",
            b"R/P",
            b"R01/P1D",
            b"20240101",
            b"\xff",
        ],
    )
}

#[test]
fn compact_date_boundaries() -> Result<(), Error> {
    cases(
        Date,
        &[b"15820101", b"20000229", b"99991231"],
        &[
            b"15811231",
            b"19000229",
            b"20230431",
            b"20240010",
            b"2024-02-29",
            b"202402290",
        ],
    )
}

#[test]
fn compact_clock_boundaries() -> Result<(), Error> {
    cases(
        TimeOfDay,
        &[b"000000", b"235959", b"123460", b"240000"],
        &[
            b"23:59:59",
            b"0000",
            b"240001",
            b"226000",
            b"050061",
            b"000000Z",
        ],
    )
}

#[test]
fn compact_date_time_boundaries() -> Result<(), Error> {
    cases(
        DateTime,
        &[b"20000229000000", b"20241231240000"],
        &[
            b"20240229T000000",
            b"2024022900000",
            b"20250229000000",
            b"20000229240001",
        ],
    )
}

#[test]
fn duration_order_fractions_and_zeroes() -> Result<(), Error> {
    cases(
        Duration,
        &[
            b"0Y0M0DT0H0M0S",
            b"T1,50S",
            b"1Y0M2D",
            b"0.0W",
            b"1.2Y",
            b"3DT12H",
        ],
        &[
            b"", b"P1D", b"01D", b"1W1D", b"1,2Y1M", b"1M1Y", b"1DT", b"T1H1D", b"T1S1M", b"T0.S",
        ],
    )
}

#[test]
fn projections_keep_offset_precision_and_short_year() -> Result<(), Error> {
    use brynja_encoding_ber::{Clock, Date as Calendar, Temporal};
    let leap = UtcTime.decode_exact::<8>(b"\x17\x0d000229000000Z", LIMITS, &mut [])?;
    let projection = leap.temporal().ok_or(Error::Schema)?;
    for century in [19, 21, 100, u16::MAX] {
        assert_eq!(projection.utc_date(century), None);
    }
    for (century, year) in [(16, 1600), (20, 2000), (24, 2400)] {
        assert_eq!(
            projection.utc_date(century),
            Some(Calendar {
                year,
                month: 2,
                day: 29
            })
        );
    }
    let wire = b"\x17\x0f8201020700-0500";
    let short = UtcTime.decode_exact::<8>(wire, LIMITS, &mut [])?;
    let projection = short.temporal().ok_or(Error::Schema)?;
    assert_eq!(projection.utc_date(19).map(|d| d.year), Some(1982));
    assert_eq!(projection.utc_date(20).map(|d| d.year), Some(2082));
    assert_eq!(projection.utc_date(99).map(|d| d.year), Some(9982));
    assert_eq!(
        short.temporal(),
        Some(Temporal::UtcTime {
            year: 82,
            month: 1,
            day: 2,
            clock: Clock {
                hour: 7,
                minute: Some(0),
                second: None,
                fraction: b"",
                offset_minutes: Some(-300)
            }
        })
    );
    let day = Calendar {
        year: 1985,
        month: 11,
        day: 6,
    };
    for (wire, minute, second, digits, offset) in [
        (
            &b"\x18\x101985110621,14159"[..],
            None,
            None,
            &b"14159"[..],
            None,
        ),
        (b"\x18\x11198511062106.456Z", Some(6), None, b"456", Some(0)),
        (
            b"\x18\x1419851106210627.30+05",
            Some(6),
            Some(27),
            b"30",
            Some(300),
        ),
    ] {
        let value = GeneralizedTime.decode_exact::<8>(wire, LIMITS, &mut [])?;
        assert_eq!(value.temporal().ok_or(Error::Schema)?.utc_date(20), None);
        assert_eq!(
            value.temporal(),
            Some(Temporal::GeneralizedTime(
                day,
                Clock {
                    hour: 21,
                    minute,
                    second,
                    fraction: digits,
                    offset_minutes: offset
                }
            ))
        );
    }
    Ok(())
}

#[test]
fn duration_visits_original_units_without_converting_to_seconds() -> Result<(), Error> {
    use brynja_encoding_ber::Temporal;
    let v = Duration.decode_exact::<8>(b"\x1f\x22\x0c0Y2MT3M4,50S", LIMITS, &mut [])?;
    assert_eq!(v.temporal(), Some(Temporal::Duration("0Y2MT3M4,50S")));
    let mut pieces = Vec::new();
    v.visit_duration(|p| pieces.push((p.number, p.unit, p.clock)))
        .ok_or(Error::Schema)?;
    assert_eq!(
        pieces,
        [
            (&b"0"[..], b'Y', false),
            (b"2", b'M', false),
            (b"3", b'M', true),
            (b"4,50", b'S', true),
        ]
    );
    let non_duration = Time.decode_exact::<8>(b"\x0e\x03P2W", LIMITS, &mut [])?;
    assert_eq!(non_duration.temporal(), Some(Temporal::Time("P2W")));
    assert!(non_duration.visit_duration(|_| pieces.clear()).is_none());
    assert_eq!(pieces.len(), 4);
    Ok(())
}

#[test]
fn compact_views_keep_end_of_day_and_leap_seconds() -> Result<(), Error> {
    use brynja_encoding_ber::{Clock, Date as Calendar, Temporal};
    let date = Calendar {
        year: 2024,
        month: 2,
        day: 29,
    };
    let clock = Clock {
        hour: 24,
        minute: Some(0),
        second: Some(0),
        fraction: b"",
        offset_minutes: None,
    };
    let input = b"\x1f\x21\x0e20240229240000";
    assert_eq!(
        DateTime
            .decode_exact::<8>(input, LIMITS, &mut [])?
            .temporal(),
        Some(Temporal::DateTime(date, clock))
    );
    assert_eq!(
        Date.decode_exact::<8>(b"\x1f\x1f\x0820240229", LIMITS, &mut [])?
            .temporal(),
        Some(Temporal::Date(date))
    );
    assert_eq!(
        TimeOfDay
            .decode_exact::<8>(b"\x1f\x20\x06235960", LIMITS, &mut [])?
            .temporal(),
        Some(Temporal::TimeOfDay(Clock {
            hour: 23,
            minute: Some(59),
            second: Some(60),
            ..clock
        }))
    );
    Ok(())
}
