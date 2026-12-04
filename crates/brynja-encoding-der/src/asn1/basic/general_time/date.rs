//! Calendar, ordinal and ISO week dates in extended notation (X.680 Table 7).

use super::pair;
use crate::asn1::time::days_in_month;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Form {
    Century,
    Year,
    Month,
    CalendarDay,
    OrdinalDay,
    Week,
    WeekDay,
}

#[derive(Eq, PartialEq)]
enum Year {
    Basic,
    Proleptic,
    Negative,
    Large(usize),
}

#[derive(Eq, PartialEq)]
pub(super) struct Date {
    pub(super) form: Form,
    year: Year,
}

fn settings(digits: &[u8], sign: Option<u8>, minimum: &[u8]) -> Year {
    if digits.len() > minimum.len() {
        Year::Large(digits.len())
    } else if sign == Some(b'-') {
        Year::Negative
    } else if digits < minimum {
        Year::Proleptic
    } else {
        Year::Basic
    }
}

impl Form {
    pub(super) fn identifies_day(self) -> bool {
        matches!(self, Self::CalendarDay | Self::OrdinalDay | Self::WeekDay)
    }
}

// Only the Gregorian cycle is needed for calendar arithmetic. Validate every
// digit, never parse the entire (potentially large) year as a machine integer.
fn cycle(digits: &[u8], sign: Option<u8>, width: usize) -> Option<u16> {
    let canonical = match sign {
        None => digits.len() == width,
        Some(b'-') if digits.len() == width => digits.iter().any(|&b| b != b'0'),
        Some(_) => digits.len() > width && !digits.starts_with(b"0"),
    };
    if !canonical {
        return None;
    }
    let r = digits.iter().try_fold(0_u16, |r, &b| {
        let d = b.checked_sub(b'0').filter(|&n| n <= 9)?;
        Some(r.checked_mul(10)?.checked_add(u16::from(d))? % 400)
    })?;
    if sign == Some(b'-') {
        Some(400_u16.checked_sub(r)? % 400)
    } else {
        Some(r)
    }
}

// Jan 1 of year 1 was Monday. Use the equivalent positive year 400+r;
// every full 400-year cycle contains an integral number of weeks.
fn weeks(r: u16) -> Option<u8> {
    let prior = 399_u16.checked_add(r)?;
    let jan1 = prior
        .checked_add(prior / 4)?
        .checked_sub(prior / 100)?
        .checked_add(prior / 400)?
        % 7;
    Some(if jan1 == 3 || (jan1 == 2 && days_in_month(r, 2) == 29) {
        53
    } else {
        52
    })
}

pub(super) fn parse(bytes: &[u8]) -> Option<Date> {
    let (sign, body) = match bytes.split_first()? {
        (&s @ (b'-' | b'+'), rest) => (Some(s), rest),
        _ => (None, bytes),
    };
    if let Some(digits) = body.strip_suffix(b"C") {
        cycle(digits, sign, 2)?;
        return Some(Date {
            form: Form::Century,
            year: settings(digits, sign, b"15"),
        });
    }
    let at = body.iter().position(|&b| b == b'-').unwrap_or(body.len());
    let (digits, suffix) = body.split_at(at);
    let r = cycle(digits, sign, 4)?;
    let form = match *suffix {
        [] => Some(Form::Year),
        [b'-', a, b] if (1..=12).contains(&pair(a, b)?) => Some(Form::Month),
        [b'-', a, b, b'-', c, d] if (1..=days_in_month(r, pair(a, b)?)).contains(&pair(c, d)?) => {
            Some(Form::CalendarDay)
        }
        [b'-', a @ b'0'..=b'3', b, c] => {
            let day = u16::from(a.checked_sub(b'0')?)
                .checked_mul(100)?
                .checked_add(u16::from(pair(b, c)?))?;
            let last = if days_in_month(r, 2) == 29 { 366 } else { 365 };
            (1..=last).contains(&day).then_some(Form::OrdinalDay)
        }
        [b'-', b'W', a, b] if (1..=weeks(r)?).contains(&pair(a, b)?) => Some(Form::Week),
        [b'-', b'W', a, b, b'-', b'1'..=b'7'] if (1..=weeks(r)?).contains(&pair(a, b)?) => {
            Some(Form::WeekDay)
        }
        _ => None,
    }?;
    Some(Date {
        form,
        year: settings(digits, sign, b"1582"),
    })
}
