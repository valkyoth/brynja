//! X.680 §38.3.6. Parse the common designation grammar without dropping
//! units. The calling codec chooses which spellings it may admit or write.
use super::Spelling;

/// One component of a valid duration. No machine-sized numeric conversion.
#[derive(Clone, Copy)]
pub struct Piece<'a> {
    /// Integral digits and any decimal mark and fraction.
    pub number: &'a [u8],
    /// Designator letter.
    pub unit: u8,
    /// On the time side of T (in particular, M is minutes not months).
    pub clock: bool,
    /// A zero component preceding a less significant component.
    pub nonfinal_zero: bool,
}

/// Parse a complete duration after removal of P. At most six components.
/// Do not publish any visited piece until this function returns Some.
pub fn duration<'a>(mut bytes: &'a [u8], mut visit: impl FnMut(Piece<'a>)) -> Option<Spelling> {
    let mut previous = 0;
    let mut clock = false;
    let mut spelling = Spelling::default();
    loop {
        if let Some(after) = bytes.strip_prefix(b"T") {
            if clock {
                return None;
            }
            clock = true;
            bytes = after;
        }
        let boundary = bytes.iter().position(u8::is_ascii_alphabetic)?;
        let (number, suffix) = bytes.split_at(boundary);
        let (&unit, rest) = suffix.split_first()?;
        let rank = match (clock, unit) {
            (false, b'W') if previous == 0 && rest.is_empty() => 1,
            (false, b'Y') => 1,
            (false, b'M') => 2,
            (false, b'D') => 3,
            (true, b'H') => 4,
            (true, b'M') => 5,
            (true, b'S') => 6,
            _ => return None,
        };
        if rank <= previous {
            return None;
        }
        previous = rank;

        let digit_end = number
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(number.len());
        let (whole, tail) = number.split_at(digit_end);
        if whole.is_empty() || (whole.len() > 1 && whole.starts_with(b"0")) {
            return None;
        }
        if let Some((&separator, fraction)) = tail.split_first()
            && (!matches!(separator, b'.' | b',')
                || !rest.is_empty()
                || fraction.is_empty()
                || !fraction.iter().all(u8::is_ascii_digit))
        {
            return None;
        }

        let nonfinal_zero = number == b"0" && !rest.is_empty();
        spelling.nonfinal_zero |= nonfinal_zero;
        spelling.comma |= tail.starts_with(b",");
        visit(Piece {
            number,
            unit,
            clock,
            nonfinal_zero,
        });
        if rest.is_empty() {
            return Some(spelling);
        }
        bytes = rest;
    }
}
