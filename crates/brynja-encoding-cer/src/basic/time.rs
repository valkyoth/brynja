//! X.680 §§38, 46–47. UTCTime and GeneralizedTime are restricted
//! VisibleStrings, not the newer TIME type and not a certificate profile.
use super::BasicType;
use brynja_encoding_asn1::__codec::time::{
    calendar, compact_clock, compact_date, days_in_month, decimal, duration, time,
};

/// A complete four-digit year, month and day. No time zone was assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Date {
    /// Calendar year.
    pub year: u16,
    /// Month, 1..=12.
    pub month: u8,
    /// Day within the month, starting at one.
    pub day: u8,
}

/// Time of day with the transmitted precision. No leap-second table or
/// conversion to a physical instant is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Clock<'a> {
    /// Local hour; only TIME-OF-DAY and DATE-TIME permit end-of-day 24.
    pub hour: u8,
    /// Minutes, always present.
    pub minute: u8,
    /// Seconds, always present. Without a zone, second 60
    /// is syntactic only: no UTC position or leap-second date is checked.
    pub second: u8,
    /// Minimal fractional-second digits of GeneralizedTime or empty.
    pub fraction: &'a [u8],
}

/// A validated time or duration. These projections do not replace the
/// received bytes or establish equivalence between calendrical expressions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Temporal<'a> {
    /// The complete TIME expression, including interval and repetition syntax.
    Time(&'a str),
    /// Calendar date.
    Date(Date),
    /// Local clock time.
    TimeOfDay(Clock<'a>),
    /// Calendar date and local clock time.
    DateTime(Date, Clock<'a>),
    /// DURATION components without the implicit P.
    Duration(&'a str),
    /// Two-digit year. Day checks use 2000–2099 so February 29 in year
    /// 00 remains possible. Resolve the century with [Self::utc_date].
    UtcTime {
        /// Low two digits only.
        year: u8,
        /// Calendar month.
        month: u8,
        /// Day of month.
        day: u8,
        /// Time of day in UTC.
        clock: Clock<'a>,
    },
    /// Four-digit date and time in UTC.
    GeneralizedTime(Date, Clock<'a>),
}

impl Temporal<'_> {
    /// Recheck a UTCTime date with the protocol's two high year digits.
    /// For example, `20` selects 2000–2099. Returns `None` for another
    /// type, an invalid calendar date, or a year outside 0000–9999.
    /// This does not convert the transmitted time to a different zone.
    #[must_use]
    pub fn utc_date(self, century: u16) -> Option<Date> {
        let Self::UtcTime {
            year, month, day, ..
        } = self
        else {
            return None;
        };
        if century > 99 || year > 99 {
            return None;
        }
        let year = century.checked_mul(100)?.checked_add(u16::from(year))?;
        (1..=days_in_month(year, month))
            .contains(&day)
            .then_some(Date { year, month, day })
    }
}

fn date(bytes: &[u8]) -> Option<Date> {
    let (year, month, day) = calendar(bytes)?;
    Some(Date { year, month, day })
}

fn clock(bytes: &[u8]) -> Option<Clock<'_>> {
    if !compact_clock(bytes) {
        return None;
    }
    let &[a, b, c, d, e, f] = bytes else {
        return None;
    };
    Some(Clock {
        hour: decimal(&[a, b])?,
        minute: decimal(&[c, d])?,
        second: decimal(&[e, f])?,
        fraction: &[],
    })
}

fn utc(bytes: &[u8]) -> Option<Temporal<'_>> {
    let (ymd, hms) = bytes.strip_suffix(b"Z")?.split_at_checked(6)?;
    let &[a, b, c, d, e, f] = ymd else {
        return None;
    };
    let date = date(&[b'2', b'0', a, b, c, d, e, f])?;
    let clock = clock(hms)?;
    (clock.hour < 24 && clock.second < 60).then_some(Temporal::UtcTime {
        year: decimal(&[a, b])?,
        month: date.month,
        day: date.day,
        clock,
    })
}

fn generalized(bytes: &[u8]) -> Option<Temporal<'_>> {
    let (ymd, tail) = bytes.strip_suffix(b"Z")?.split_at_checked(8)?;
    let (hms, fraction) = tail.split_at_checked(6)?;
    let d = date(ymd)?;
    let mut t = clock(hms)?;
    if t.hour == 24
        || (t.second == 60
            && (t.hour != 23 || t.minute != 59 || d.day != days_in_month(d.year, d.month)))
    {
        return None;
    }
    if !fraction.is_empty() {
        let digits = fraction.strip_prefix(b".")?;
        if digits.is_empty()
            || digits.last() == Some(&b'0')
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        t.fraction = digits;
    }
    Some(Temporal::GeneralizedTime(d, t))
}

pub(super) fn parse(kind: BasicType, bytes: &[u8]) -> Option<Temporal<'_>> {
    match kind {
        BasicType::Time => {
            let s = time(bytes)?;
            if s.comma || s.whole_hour_minutes || s.repeated_offset || s.nonfinal_zero {
                return None;
            }
            Some(Temporal::Time(core::str::from_utf8(bytes).ok()?))
        }
        BasicType::Date if compact_date(bytes) => Some(Temporal::Date(date(bytes)?)),
        BasicType::TimeOfDay => Some(Temporal::TimeOfDay(clock(bytes)?)),
        BasicType::DateTime => {
            let (d, t) = bytes.split_at_checked(8)?;
            compact_date(d).then_some(Temporal::DateTime(date(d)?, clock(t)?))
        }
        BasicType::Duration => {
            let s = duration(bytes, |_| {})?;
            if s.comma || s.nonfinal_zero {
                return None;
            }
            Some(Temporal::Duration(core::str::from_utf8(bytes).ok()?))
        }
        BasicType::UtcTime => utc(bytes),
        BasicType::GeneralizedTime => generalized(bytes),
        _ => None,
    }
}
