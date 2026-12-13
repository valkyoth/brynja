//! X.680 §§38.2–4. Report spelling choices instead of imposing a wire policy.

/// Extended calendar dates.
pub mod date;
mod duration;
mod interval;
pub use duration::{Piece, duration};

/// Non-unique spellings present in a syntactically valid TIME or DURATION.
#[derive(Default)]
pub struct Spelling {
    /// A decimal separator was a comma.
    pub comma: bool,
    /// A duration had a zero unit before its final unit.
    pub nonfinal_zero: bool,
    /// A time difference included a zero minutes field.
    pub whole_hour_minutes: bool,
    /// An interval repeated the start's numeric offset at the end.
    pub repeated_offset: bool,
}

/// Check a TIME value in extended value notation, including intervals.
#[must_use]
pub fn time(bytes: &[u8]) -> Option<Spelling> {
    let mut spelling = Spelling::default();
    interval::accepts(bytes, &mut spelling).then_some(spelling)
}

/// Gregorian month length; zero for an unknown month.
#[must_use]
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

struct Point {
    date: Option<date::Date>,
    clock: Option<Clock>,
}

fn point(bytes: &[u8], inherited: Zone, spelling: &mut Spelling) -> Option<Point> {
    if let Some(at) = bytes.iter().position(|&b| b == b'T') {
        let (prefix, tail) = bytes.split_at(at);
        let date = date::parse(prefix)?;
        if !date.form.identifies_day() {
            return None;
        }
        let clock = clock(
            tail.strip_prefix(b"T")?,
            inherited,
            Some(date.edge),
            spelling,
        )?;
        Some(Point {
            date: Some(date),
            clock: Some(clock),
        })
    } else if let Some(c) = clock(bytes, inherited, None, spelling) {
        Some(Point {
            date: None,
            clock: Some(c),
        })
    } else {
        Some(Point {
            date: Some(date::parse(bytes)?),
            clock: None,
        })
    }
}

fn pair(tens: u8, units: u8) -> Option<u8> {
    if tens.is_ascii_digit() && units.is_ascii_digit() {
        tens.checked_sub(b'0')?
            .checked_mul(10)?
            .checked_add(units.checked_sub(b'0')?)
    } else {
        None
    }
}

// X.680 Table 6 gives -15:00..+15:00; use that normative range, not
// the +16 upper bound mentioned in informative Annex J.2.11.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Zone {
    Local,
    Utc,
    Offset(i16),
}

fn zone(bytes: &[u8], spelling: &mut Spelling) -> Option<Zone> {
    let (sign, h, m) = match *bytes {
        [] => return Some(Zone::Local),
        [b'Z'] => return Some(Zone::Utc),
        [s @ (b'+' | b'-'), a, b] => (s, pair(a, b), Some(0)),
        [s @ (b'+' | b'-'), a, b, b':', c, d] => {
            let minutes = pair(c, d)?;
            spelling.whole_hour_minutes |= minutes == 0;
            (s, pair(a, b), Some(minutes))
        }
        _ => return None,
    };
    let minutes = i16::from(h?)
        .checked_mul(60)?
        .checked_add(i16::from(m.filter(|&n| n < 60)?))?;
    if minutes > 900 || (minutes == 0 && sign == b'-') {
        return None;
    }
    Some(Zone::Offset(if sign == b'-' {
        minutes.checked_neg()?
    } else {
        minutes
    }))
}

struct Clock {
    fields_width: usize,
    fraction_width: usize,
    offset: Zone,
    midnight: Option<u8>,
}

// A local time with no specified offset does not identify a UTC minute.
// For a positive offset the last UTC minute falls on the first *local*
// day of the following month. A bare clock has no date to constrain.
fn leap_slot(h: u8, m: u8, zone: Zone, day: Option<date::Edge>) -> Option<()> {
    let offset = match zone {
        Zone::Local => return Some(()),
        Zone::Utc => 0,
        Zone::Offset(n) => n,
    };
    let local = i16::from(h).checked_mul(60)?.checked_add(i16::from(m))?;
    let expected = if offset > 0 {
        date::Edge::First
    } else {
        date::Edge::Last
    };
    (local.checked_sub(offset)?.rem_euclid(1440) == 1439 && day.is_none_or(|d| d == expected))
        .then_some(())
}

fn clock(
    bytes: &[u8],
    inherited: Zone,
    day: Option<date::Edge>,
    spelling: &mut Spelling,
) -> Option<Clock> {
    let zone_at = bytes
        .iter()
        .position(|b| matches!(b, b'Z' | b'+' | b'-'))
        .unwrap_or(bytes.len());
    let (local, offset) = bytes.split_at(zone_at);
    let offset = zone(offset, spelling)?;
    let (whole, fraction) = match local.iter().position(|&b| matches!(b, b'.' | b',')) {
        Some(at) => {
            let (whole, tail) = local.split_at(at);
            let (&mark, digits) = tail.split_first()?;
            spelling.comma |= mark == b',';
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            (whole, digits)
        }
        None => (local, &[][..]),
    };
    let (hours, minutes, seconds) = match *whole {
        [a, b] => (pair(a, b), Some(0), Some(0)),
        [a, b, b':', c, d] => (pair(a, b), pair(c, d), Some(0)),
        [a, b, b':', c, d, b':', e, f] => (pair(a, b), pair(c, d), pair(e, f)),
        _ => return None,
    };
    let (h, m, s) = (hours?, minutes?, seconds?);
    if s == 60 {
        leap_slot(
            h,
            m,
            if offset == Zone::Local {
                inherited
            } else {
                offset
            },
            day,
        )?;
    }
    let midnight = (matches!(h, 0 | 24) && m == 0 && s == 0 && fraction.iter().all(|&b| b == b'0'))
        .then_some(h);
    ((h < 24 && m < 60 && s <= 60) || midnight == Some(24)).then_some(Clock {
        fields_width: whole.len(),
        fraction_width: fraction.len(),
        offset,
        midnight,
    })
}

/// An ASCII decimal pair.
#[must_use]
pub fn decimal(bytes: &[u8]) -> Option<u8> {
    let &[a, b] = bytes else {
        return None;
    };
    pair(a, b)
}

/// Compact YYYYMMDD, including proleptic years for GeneralizedTime.
#[must_use]
pub fn calendar(bytes: &[u8]) -> Option<(u16, u8, u8)> {
    let &[a, b, c, d, e, f, g, h] = bytes else {
        return None;
    };
    let year = u16::from(pair(a, b)?)
        .checked_mul(100)?
        .checked_add(u16::from(pair(c, d)?))?;
    let (month, day) = (pair(e, f)?, pair(g, h)?);
    (1..=days_in_month(year, month))
        .contains(&day)
        .then_some((year, month, day))
}

/// DATE in X.680 §38.4 has the Basic year setting.
#[must_use]
pub fn compact_date(bytes: &[u8]) -> bool {
    calendar(bytes).is_some_and(|(year, _, _)| year >= 1582)
}

/// Local TIME-OF-DAY. Permit end-of-day midnight and the leap-second
/// spelling; no claim that an insertion actually occurred.
#[must_use]
pub fn compact_clock(bytes: &[u8]) -> bool {
    let &[a, b, c, d, e, f] = bytes else {
        return false;
    };
    matches!(
        (pair(a, b), pair(c, d), pair(e, f)),
        (Some(0..=23), Some(0..=59), Some(0..=60)) | (Some(24), Some(0), Some(0))
    )
}
