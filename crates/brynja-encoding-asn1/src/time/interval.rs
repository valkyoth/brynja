//! X.680 Tables 6–7. Only one interval, optionally recurring.

use super::{Point, Spelling, Zone, duration, point};

fn valid_duration(body: &[u8], spelling: &mut Spelling) -> bool {
    let Some(found) = duration(body, |_| {}) else {
        return false;
    };
    spelling.comma |= found.comma;
    spelling.nonfinal_zero |= found.nonfinal_zero;
    true
}

fn compatible(start: Point, end: Point, spelling: &mut Spelling) -> bool {
    match (start.date, end.date) {
        (None, None) => {}
        (Some(a), Some(b)) if a.same_settings(&b) => {}
        _ => return false,
    }
    match (start.clock, end.clock) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.fields_width == b.fields_width
                && a.fraction_width == b.fraction_width
                && !matches!((a.midnight,b.midnight), (Some(x),Some(y)) if x != y)
                && match a.offset {
                    Zone::Local | Zone::Utc => a.offset == b.offset,
                    // A missing numeric offset inherits the start offset. A
                    // different offset is explicit; repeating the same one is BER-only.
                    offset => {
                        spelling.repeated_offset = b.offset == offset;
                        b.offset != Zone::Utc
                    }
                }
        }
        _ => false,
    }
}

pub(super) fn accepts(bytes: &[u8], spelling: &mut Spelling) -> bool {
    let mut parts = bytes.split(|&b| b == b'/');
    let Some(first) = parts.next() else {
        return false;
    };
    let recurring = first.starts_with(b"R");
    let left = if let Some(n) = first.strip_prefix(b"R") {
        if (n.len() > 1 && n.starts_with(b"0")) || !n.iter().all(u8::is_ascii_digit) {
            return false;
        }
        let Some(left) = parts.next() else {
            return false;
        };
        left
    } else {
        first
    };
    let right = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let d = left.strip_prefix(b"P");
    match (d, right) {
        (Some(body), None) => valid_duration(body, spelling),
        (None, None) => !recurring && point(left, Zone::Local, spelling).is_some(),
        (Some(body), Some(end)) => {
            valid_duration(body, spelling) && point(end, Zone::Local, spelling).is_some()
        }
        (None, Some(end)) => {
            let Some(start) = point(left, Zone::Local, spelling) else {
                return false;
            };
            let inherited = start.clock.as_ref().map_or(Zone::Local, |c| c.offset);
            match end.strip_prefix(b"P") {
                Some(body) => valid_duration(body, spelling),
                None => {
                    point(end, inherited, spelling).is_some_and(|e| compatible(start, e, spelling))
                }
            }
        }
    }
}
