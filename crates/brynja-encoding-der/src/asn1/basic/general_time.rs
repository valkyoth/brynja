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

struct Point<'a> {
    date: Option<date::Date>,
    clock: Option<Clock<'a>>,
}

fn point(bytes: &[u8]) -> Option<Point<'_>> {
    if let Some(at) = bytes.iter().position(|&b| b == b'T') {
        let (prefix, tail) = bytes.split_at(at);
        let date = date::parse(prefix)?;
        if !date.form.identifies_day() {
            return None;
        }
        Some(Point {
            date: Some(date),
            clock: Some(clock(tail.strip_prefix(b"T")?)?),
        })
    } else if let Some(c) = clock(bytes) {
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
fn zone(bytes: &[u8]) -> bool {
    let (sign, h, m) = match *bytes {
        [] | [b'Z'] => return true,
        [s @ (b'+' | b'-'), a, b] => (s, pair(a, b), Some(0)),
        [s @ (b'+' | b'-'), a, b, b':', c, d] => (s, pair(a, b), pair(c, d).filter(|&n| n != 0)),
        _ => return false,
    };
    matches!((h, m), (Some(h), Some(m)) if m < 60 && (h < 15 || (h == 15 && m == 0))
        && (sign == b'+' || h != 0 || m != 0))
}

struct Clock<'a> {
    fields_width: usize,
    fraction_width: usize,
    offset: &'a [u8],
    midnight: Option<u8>,
}

fn clock(bytes: &[u8]) -> Option<Clock<'_>> {
    let zone_at = bytes
        .iter()
        .position(|b| matches!(b, b'Z' | b'+' | b'-'))
        .unwrap_or(bytes.len());
    let (local, offset) = bytes.split_at(zone_at);
    if !zone(offset) {
        return None;
    }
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
    let midnight = (matches!(h, 0 | 24) && m == 0 && s == 0 && fraction.iter().all(|&b| b == b'0'))
        .then_some(h);
    ((h < 24 && m < 60 && s <= 60) || midnight == Some(24)).then_some(Clock {
        fields_width: whole.len(),
        fraction_width: fraction.len(),
        offset,
        midnight,
    })
}
