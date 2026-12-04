//! DATE, TIME-OF-DAY and DATE-TIME (X.680 §38.4; X.690 §8.26).

use super::{Asn1Error, days_in_month, decimal, decimal_four};

#[cfg(test)]
mod tests;

pub(in crate::asn1) fn date(bytes: &[u8]) -> Result<(), Asn1Error> {
    if bytes.len() != 8 {
        return Err(Asn1Error::InvalidTime);
    }
    let year = decimal_four(bytes, 0)?;
    let month = decimal(bytes, 4, 2)?;
    let day = decimal(bytes, 6, 2)?;
    // Year=Basic, not the wider Proleptic, Negative or Large settings.
    if year < 1582 || day == 0 || day > days_in_month(year, month) {
        return Err(Asn1Error::InvalidTime);
    }
    Ok(())
}

pub(in crate::asn1) fn time_of_day(bytes: &[u8]) -> Result<(), Asn1Error> {
    if bytes.len() != 6 {
        return Err(Asn1Error::InvalidTime);
    }
    let hour = decimal(bytes, 0, 2)?;
    let minute = decimal(bytes, 2, 2)?;
    let second = decimal(bytes, 4, 2)?;
    // Local HMS: preserve end-of-day midnight, do not roll it forward.
    // 60 is the leap-second spelling, not evidence that an insertion occurred.
    if (hour < 24 && minute < 60 && second <= 60) || (hour, minute, second) == (24, 0, 0) {
        Ok(())
    } else {
        Err(Asn1Error::InvalidTime)
    }
}

pub(in crate::asn1) fn date_time(bytes: &[u8]) -> Result<(), Asn1Error> {
    let (ymd, hms) = bytes.split_at_checked(8).ok_or(Asn1Error::InvalidTime)?;
    date(ymd)?;
    time_of_day(hms)
}
