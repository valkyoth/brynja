//! X.690 §8.1.2. EOC handling and byte budgets belong to each codec.

/// ASN.1 tag class encoded in identifier bits 8 and 7.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TagClass {
    /// Universal class.
    Universal,
    /// Application class.
    Application,
    /// Context-specific class.
    ContextSpecific,
    /// Private class.
    Private,
}

/// Splits the class, constructed bit and low five bits (31 introduces high tag form).
#[must_use]
pub const fn identifier_parts(first: u8) -> (TagClass, bool, u8) {
    let class = match first >> 6 {
        0 => TagClass::Universal,
        1 => TagClass::Application,
        2 => TagClass::ContextSpecific,
        _ => TagClass::Private,
    };
    (class, first & 0x20 != 0, first & 0x1f)
}

/// Failure to extend a high-tag number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TagError {
    /// Leading zero group or high form used below 31.
    NonMinimal,
    /// The caller's u64 representation cannot hold the number.
    Overflow,
}

impl core::fmt::Display for TagError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NonMinimal => "non-minimal ASN.1 high tag",
            Self::Overflow => "ASN.1 tag number exceeds u64",
        })
    }
}

impl core::error::Error for TagError {}

/// Accumulate one high-tag octet. Begin at zero and stop on a clear high bit.
/// A successful first group is nonzero, so zero also identifies the first step.
pub fn high_tag_digit(prefix: u64, octet: u8) -> Result<u64, TagError> {
    let group = octet & 0x7f;
    if prefix == 0 && group == 0 {
        return Err(TagError::NonMinimal);
    }
    let number = prefix
        .checked_mul(128)
        .and_then(|value| value.checked_add(u64::from(group)))
        .ok_or(TagError::Overflow)?;
    if octet & 0x80 == 0 && number < 31 {
        return Err(TagError::NonMinimal);
    }
    Ok(number)
}
