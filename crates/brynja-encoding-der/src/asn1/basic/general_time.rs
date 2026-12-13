//! X.690 §11.9 restricts the common TIME value notation.
use super::Asn1Error;
use brynja_encoding_asn1::__codec::time;
#[cfg(test)]
use time::date;

#[cfg(test)]
mod interval;
#[cfg(test)]
mod tests;

pub(super) fn validate(bytes: &[u8]) -> Result<(), Asn1Error> {
    let s = time::time(bytes).ok_or(Asn1Error::InvalidTime)?;
    if s.comma || s.whole_hour_minutes || s.repeated_offset || s.nonfinal_zero {
        return Err(Asn1Error::InvalidTime);
    }
    Ok(())
}
