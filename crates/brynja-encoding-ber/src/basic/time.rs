//! X.680 §§38, 46–47. UTCTime and GeneralizedTime are restricted
//! VisibleStrings, not the newer TIME type and not a certificate profile.
use super::{BasicType, BasicValue};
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
    /// Missing for hour precision.
    pub minute: Option<u8>,
    /// Missing for minute or hour precision. Without a zone, second 60
    /// is syntactic only: no UTC position or leap-second date is checked.
    pub second: Option<u8>,
    /// Fraction digits of the last present unit without the separator.
    /// Empty when no fraction was supplied. Trailing zeroes are retained.
    pub fraction: &'a [u8],
    /// Local time minus UTC, in minutes. None if no zone was supplied.
    pub offset_minutes: Option<i16>,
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
    /// DURATION components without the implicit P. See [BasicValue::visit_duration].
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
        /// Time of day with zone.
        clock: Clock<'a>,
    },
    /// Four-digit date and time with optional zone.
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

/// A component of a DURATION without rounding to a machine number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurationComponent<'a> {
    /// Whole digits and any decimal separator and fraction.
    pub number: &'a [u8],
    /// ASCII designator: Y, M, W, D, H or S.
    pub unit: u8,
    /// True after T, so that M denotes minutes rather than months.
    pub clock: bool,
}

impl<'a> BasicValue<'a> {
    /// Return the time representation of a validated temporal type.
    pub fn temporal(self) -> Option<Temporal<'a>> {
        parse(self.kind, self.payload)
    }

    /// Visit each component of a DURATION in wire order, including zeroes.
    /// Returns None without visiting anything for any other type.
    pub fn visit_duration(self, mut visit: impl FnMut(DurationComponent<'a>)) -> Option<()> {
        if self.kind != BasicType::Duration {
            return None;
        }
        duration(self.payload, |part| {
            visit(DurationComponent {
                number: part.number,
                unit: part.unit,
                clock: part.clock,
            })
        })?;
        Some(())
    }
}

fn date(bytes: &[u8]) -> Option<Date> {
    let (year, month, day) = calendar(bytes)?;
    Some(Date { year, month, day })
}

fn compact(bytes: &[u8]) -> Option<Clock<'_>> {
    if !compact_clock(bytes) {
        return None;
    }
    let (hour, tail) = bytes.split_at_checked(2)?;
    let (minute, second) = tail.split_at_checked(2)?;
    Some(Clock {
        hour: decimal(hour)?,
        minute: Some(decimal(minute)?),
        second: Some(decimal(second)?),
        fraction: &[],
        offset_minutes: None,
    })
}

pub(super) fn parse(kind: BasicType, bytes: &[u8]) -> Option<Temporal<'_>> {
    match kind {
        BasicType::Time => {
            time(bytes)?;
            Some(Temporal::Time(core::str::from_utf8(bytes).ok()?))
        }
        BasicType::Date if compact_date(bytes) => Some(Temporal::Date(date(bytes)?)),
        BasicType::TimeOfDay => Some(Temporal::TimeOfDay(compact(bytes)?)),
        BasicType::DateTime => {
            let (d, t) = bytes.split_at_checked(8)?;
            compact_date(d).then_some(Temporal::DateTime(date(d)?, compact(t)?))
        }
        BasicType::Duration => {
            duration(bytes, |_| {})?;
            Some(Temporal::Duration(core::str::from_utf8(bytes).ok()?))
        }
        BasicType::UtcTime => utc(bytes),
        BasicType::GeneralizedTime => generalized(bytes),
        _ => None,
    }
}

// Use 2000..2099 only for checking day numbers. YY=00 could be a leap
// year; mapping it to a particular century is a protocol decision.
fn utc(bytes: &[u8]) -> Option<Temporal<'_>> {
    let (date, rest) = bytes.split_at_checked(6)?;
    let &[a, b, c, d, e, f] = date else {
        return None;
    };
    calendar(&[b'2', b'0', a, b, c, d, e, f])?;
    let (clock, offset_minutes) = suffix(rest, false)?;
    let (hour, clock) = clock.split_at_checked(2)?;
    let (minute, second) = clock.split_at_checked(2)?;
    let hour = decimal(hour)?;
    let minute = decimal(minute)?;
    let second = if second.is_empty() {
        None
    } else {
        Some(decimal(second)?)
    };
    if hour >= 24 || minute >= 60 || second.is_some_and(|s| s >= 60) {
        return None;
    }
    Some(Temporal::UtcTime {
        year: decimal(&[a, b])?,
        month: decimal(&[c, d])?,
        day: decimal(&[e, f])?,
        clock: Clock {
            hour,
            minute: Some(minute),
            second,
            fraction: &[],
            offset_minutes,
        },
    })
}

fn suffix(bytes: &[u8], general: bool) -> Option<(&[u8], Option<i16>)> {
    let Some(i) = bytes.iter().position(|b| matches!(b, b'Z' | b'+' | b'-')) else {
        return general.then_some((bytes, None));
    };
    let (clock, zone) = bytes.split_at(i);
    if zone == b"Z" {
        return Some((clock, Some(0)));
    }
    let (&sign, digits) = zone.split_first()?;
    if sign != b'+' && sign != b'-' {
        return None;
    }
    let (h, m) = digits.split_at_checked(2)?;
    let hours = decimal(h)?;
    let minutes = if general && m.is_empty() {
        0
    } else {
        decimal(m)?
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    let n = i16::from(hours)
        .checked_mul(60)?
        .checked_add(i16::from(minutes))?;
    // X.680 §47.3 gives UTCTime its own signed hhmm grammar. The
    // ISO 8601 negative-zero restriction belongs to GeneralizedTime.
    if general && sign == b'-' && n == 0 {
        return None;
    }
    Some((clock, Some(if sign == b'-' { n.checked_neg()? } else { n })))
}

fn generalized(bytes: &[u8]) -> Option<Temporal<'_>> {
    let (date, rest) = bytes.split_at_checked(8)?;
    let (year, month, day) = calendar(date)?;
    let (local, offset) = suffix(rest, true)?;
    let (whole, fraction) = match local.iter().position(|b| matches!(b, b'.' | b',')) {
        Some(i) => {
            let (whole, suffix) = local.split_at(i);
            let (_, fraction) = suffix.split_first()?;
            if fraction.is_empty() || !fraction.iter().all(u8::is_ascii_digit) {
                return None;
            }
            (whole, fraction)
        }
        None => (local, &[][..]),
    };
    let (h, rest) = whole.split_at_checked(2)?;
    let h = decimal(h)?;
    let (m, s) = match rest {
        [] => (0, 0),
        [_, _] => (decimal(rest)?, 0),
        [_, _, _, _] => {
            let (minutes, seconds) = rest.split_at(2);
            (decimal(minutes)?, decimal(seconds)?)
        }
        _ => return None,
    };
    // X.680 §46.2 excludes end-of-day midnight at every precision.
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    let result = Temporal::GeneralizedTime(
        Date { year, month, day },
        Clock {
            hour: h,
            minute: (rest.len() >= 2).then_some(m),
            second: (rest.len() == 4).then_some(s),
            fraction,
            offset_minutes: offset,
        },
    );
    if s == 60
        && let Some(n) = offset
    {
        let local = i16::from(h).checked_mul(60)?.checked_add(i16::from(m))?;
        let expected = if n > 0 { 1 } else { days_in_month(year, month) };
        if local.checked_sub(n)?.rem_euclid(1440) != 1439 || day != expected {
            return None;
        }
    }
    Some(result)
}
