//! TIME uses value notation, not the compact encoding of the useful time types.

use super::{Asn1Error, duration};

mod date;
mod interval;
#[cfg(test)]
mod tests;

pub(super) fn validate(bytes: &[u8]) -> Result<(), Asn1Error> {
    interval::accepts(bytes)
        .then_some(())
        .ok_or(Asn1Error::InvalidTime)
}

struct Point {
    date: Option<date::Date>,
    clock: Option<Clock>,
}

fn point(bytes: &[u8], inherited: Zone) -> Option<Point> {
    if let Some(at) = bytes.iter().position(|&b| b == b'T') {
        let (prefix, tail) = bytes.split_at(at);
        let date = date::parse(prefix)?;
        if !date.form.identifies_day() {
            return None;
        }
        let clock = clock(tail.strip_prefix(b"T")?, inherited, Some(date.edge))?;
        Some(Point {
            date: Some(date),
            clock: Some(clock),
        })
    } else if let Some(c) = clock(bytes, inherited, None) {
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

fn zone(bytes: &[u8]) -> Option<Zone> {
    let (sign, h, m) = match *bytes {
        [] => return Some(Zone::Local),
        [b'Z'] => return Some(Zone::Utc),
        [s @ (b'+' | b'-'), a, b] => (s, pair(a, b), Some(0)),
        [s @ (b'+' | b'-'), a, b, b':', c, d] => (s, pair(a, b), pair(c, d).filter(|&n| n != 0)),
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

fn clock(bytes: &[u8], inherited: Zone, day: Option<date::Edge>) -> Option<Clock> {
    let zone_at = bytes
        .iter()
        .position(|b| matches!(b, b'Z' | b'+' | b'-'))
        .unwrap_or(bytes.len());
    let (local, offset) = bytes.split_at(zone_at);
    let offset = zone(offset)?;
    let (whole, fraction) = match local.iter().position(|&b| b == b'.') {
        Some(at) => {
            let (whole, tail) = local.split_at(at);
            let (_, digits) = tail.split_first()?;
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
