//! Calendar, ordinal and ISO week dates in extended notation (X.680 Table 7).

use super::days_in_month;
use super::pair;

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

/// Valid extended date and the month boundary needed for leap-second checks.
pub struct Date {
    pub(super) form: Form,
    year: Year,
    /// Position relative to a calendar month.
    pub edge: Edge,
}

impl Date {
    pub(super) fn same_settings(&self, other: &Self) -> bool {
        self.form == other.form && self.year == other.year
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
/// Month boundary in the calendar corresponding to any date notation.
pub enum Edge {
    /// First day.
    First,
    /// Last day.
    Last,
    /// Neither boundary or no single day.
    Other,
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
fn january_first(r: u16) -> Option<u16> {
    let prior = 399_u16.checked_add(r)?;
    Some(
        prior
            .checked_add(prior / 4)?
            .checked_sub(prior / 100)?
            .checked_add(prior / 400)?
            % 7,
    )
}

fn weeks(r: u16) -> Option<u8> {
    let jan1 = january_first(r)?;
    Some(if jan1 == 3 || (jan1 == 2 && days_in_month(r, 2) == 29) {
        53
    } else {
        52
    })
}

fn month_edge(day: u16, last: u16) -> Edge {
    match day {
        1 => Edge::First,
        n if n == last => Edge::Last,
        _ => Edge::Other,
    }
}

// An ISO week-year can overlap either adjacent calendar year by a few
// days. At the two edges only Dec 31 and Jan 1 can be relevant.
fn ordinal_edge(r: u16, mut day: u16) -> Option<Edge> {
    if day == 0 {
        return Some(Edge::Last);
    }
    for month in 1..=12 {
        let last = u16::from(days_in_month(r, month));
        if day <= last {
            return Some(month_edge(day, last));
        }
        day = day.checked_sub(last)?;
    }
    Some(month_edge(day, 31))
}

/// Check a complete extended date from X.680 Table 7.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Date> {
    let (sign, body) = match bytes.split_first()? {
        (&s @ (b'-' | b'+'), rest) => (Some(s), rest),
        _ => (None, bytes),
    };
    if let Some(digits) = body.strip_suffix(b"C") {
        cycle(digits, sign, 2)?;
        return Some(Date {
            form: Form::Century,
            year: settings(digits, sign, b"15"),
            edge: Edge::Other,
        });
    }
    let at = body.iter().position(|&b| b == b'-').unwrap_or(body.len());
    let (digits, suffix) = body.split_at(at);
    let r = cycle(digits, sign, 4)?;
    let mut edge = Edge::Other;
    let form = match *suffix {
        [] => Some(Form::Year),
        [b'-', a, b] if (1..=12).contains(&pair(a, b)?) => Some(Form::Month),
        [b'-', a, b, b'-', c, d] if (1..=days_in_month(r, pair(a, b)?)).contains(&pair(c, d)?) => {
            edge = month_edge(
                u16::from(pair(c, d)?),
                u16::from(days_in_month(r, pair(a, b)?)),
            );
            Some(Form::CalendarDay)
        }
        [b'-', a @ b'0'..=b'3', b, c] => {
            let day = u16::from(a.checked_sub(b'0')?)
                .checked_mul(100)?
                .checked_add(u16::from(pair(b, c)?))?;
            let last = if days_in_month(r, 2) == 29 { 366 } else { 365 };
            edge = ordinal_edge(r, day)?;
            (1..=last).contains(&day).then_some(Form::OrdinalDay)
        }
        [b'-', b'W', a, b] if (1..=weeks(r)?).contains(&pair(a, b)?) => Some(Form::Week),
        [b'-', b'W', a, b, b'-', weekday @ b'1'..=b'7']
            if (1..=weeks(r)?).contains(&pair(a, b)?) =>
        {
            // Week 1 is the week containing January 4.
            let jan = january_first(r)?;
            let week = u16::from(pair(a, b)?).checked_sub(1)?;
            let n = week
                .checked_mul(7)?
                .checked_add(u16::from(weekday.checked_sub(b'0')?))?
                .checked_add(if jan > 3 { 7 } else { 0 })?;
            if let Some(day) = n.checked_sub(jan) {
                edge = ordinal_edge(r, day)?;
            }
            Some(Form::WeekDay)
        }
        _ => None,
    }?;
    Some(Date {
        form,
        year: settings(digits, sign, b"1582"),
        edge,
    })
}
