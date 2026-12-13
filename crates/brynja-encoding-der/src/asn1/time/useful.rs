//! DATE, TIME-OF-DAY and DATE-TIME (X.680 §38.4; X.690 §8.26).

use super::Asn1Error;
use brynja_encoding_asn1::__codec::time;

#[cfg(test)]
mod tests;

pub(in crate::asn1) fn date(bytes: &[u8]) -> Result<(), Asn1Error> {
    time::compact_date(bytes)
        .then_some(())
        .ok_or(Asn1Error::InvalidTime)
}

pub(in crate::asn1) fn time_of_day(bytes: &[u8]) -> Result<(), Asn1Error> {
    time::compact_clock(bytes)
        .then_some(())
        .ok_or(Asn1Error::InvalidTime)
}

pub(in crate::asn1) fn date_time(bytes: &[u8]) -> Result<(), Asn1Error> {
    let (ymd, hms) = bytes.split_at_checked(8).ok_or(Asn1Error::InvalidTime)?;
    date(ymd)?;
    time_of_day(hms)
}
