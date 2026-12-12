//! Exact public REAL values (X.690 §§8.5, 11.3). No rounding or base conversion.

use super::{Asn1Error, BasicError, BasicType, BasicValue, CanonicalInteger};

#[cfg(test)]
mod tests;

/// Exact components of an ASN.1 REAL. Construction accepts normalized parts,
/// not approximate machine values. Binary and decimal are distinct bases.
///
/// ```
/// use brynja_encoding_der::{BasicType, RealParts};
/// let parts = RealParts::Decimal { negative: false, coefficient: b"375", exponent: b"-3" };
/// let mut stage = [0; 8];
/// let value = parts.encode(&mut stage, 8).unwrap();
/// assert_eq!(value.kind(), BasicType::Real);
/// assert_eq!(value.contents(), b"\x03375.E-3");
/// assert!(value.real_parts().unwrap() == parts);
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum RealParts<'a> {
    /// Positive zero (empty contents).
    PlusZero,
    /// Negative zero (distinct from positive zero).
    MinusZero,
    /// Positive infinity.
    PlusInfinity,
    /// Negative infinity.
    MinusInfinity,
    /// ASN.1 NOT-A-NUMBER (no payload).
    NotANumber,
    /// Sign times an unsigned odd magnitude times two to a signed exponent.
    Binary {
        /// True for a negative value.
        negative: bool,
        /// Minimal unsigned big-endian magnitude, without leading zeroes.
        magnitude: &'a [u8],
        /// Minimal big-endian two's complement, 1 to 255 octets.
        exponent: &'a [u8],
    },
    /// Sign times a decimal integer coefficient times ten to an exponent.
    Decimal {
        /// True for a negative value.
        negative: bool,
        /// ASCII digits, neither starting nor ending with zero.
        coefficient: &'a [u8],
        /// Canonical ASCII exponent: `+0`, positive digits, or minus and digits.
        exponent: &'a [u8],
    },
}

fn binary_valid(magnitude: &[u8], exponent: &[u8]) -> bool {
    magnitude.first().is_some_and(|&b| b != 0)
        && magnitude.last().is_some_and(|b| b & 1 == 1)
        && exponent.len() <= usize::from(u8::MAX)
        && CanonicalInteger::from_contents(exponent).is_ok()
}

fn digits_nonzero_start(bytes: &[u8]) -> bool {
    matches!(bytes.first(), Some(b'1'..=b'9')) && bytes.iter().all(u8::is_ascii_digit)
}

fn decimal_valid(coefficient: &[u8], exponent: &[u8]) -> bool {
    digits_nonzero_start(coefficient)
        && coefficient.last() != Some(&b'0')
        && (exponent == b"+0"
            || digits_nonzero_start(exponent.strip_prefix(b"-").unwrap_or(exponent)))
}

pub(super) fn parse(bytes: &[u8]) -> Result<RealParts<'_>, Asn1Error> {
    use Asn1Error::InvalidReal;
    Ok(match bytes {
        [] => RealParts::PlusZero,
        [0x40] => RealParts::PlusInfinity,
        [0x41] => RealParts::MinusInfinity,
        [0x42] => RealParts::NotANumber,
        [0x43] => RealParts::MinusZero,
        [3, nr3 @ ..] => {
            let digits = nr3.strip_prefix(b"-").unwrap_or(nr3);
            let point = digits.iter().position(|&b| b == b'.').ok_or(InvalidReal)?;
            let (coefficient, suffix) = digits.split_at(point);
            let exponent = suffix.strip_prefix(b".E").ok_or(InvalidReal)?;
            if !decimal_valid(coefficient, exponent) {
                return Err(InvalidReal);
            }
            RealParts::Decimal {
                negative: nr3.starts_with(b"-"),
                coefficient,
                exponent,
            }
        }
        // Only base two and scale zero. The low two bits encode the exponent length.
        [head @ (0x80..=0x83 | 0xc0..=0xc3), tail @ ..] => {
            let (width, payload) = match head & 3 {
                0 => (1, tail),
                1 => (2, tail),
                2 => (3, tail),
                _ => match tail.split_first() {
                    Some((&n, rest)) if n >= 4 => (usize::from(n), rest),
                    _ => return Err(InvalidReal),
                },
            };
            let (exponent, magnitude) = payload.split_at_checked(width).ok_or(InvalidReal)?;
            if !binary_valid(magnitude, exponent) {
                return Err(InvalidReal);
            }
            RealParts::Binary {
                negative: head & 0x40 != 0,
                magnitude,
                exponent,
            }
        }
        _ => return Err(InvalidReal),
    })
}

impl<'a> BasicValue<'a> {
    /// Returns exact REAL components, or an unexpected-tag error for another type.
    pub fn real_parts(self) -> Result<RealParts<'a>, Asn1Error> {
        if self.kind != BasicType::Real {
            return Err(Asn1Error::UnexpectedTag);
        }
        parse(self.contents)
    }
}

impl RealParts<'_> {
    /// Stages canonical REAL contents in public caller memory. Returns a value
    /// ready for `plan` and `write_exact`. Refuses non-normalized parts; on
    /// any error leaves all workspace unchanged. No exponentiation is performed.
    pub fn encode<'a>(
        self,
        workspace: &'a mut [u8],
        max_octets: usize,
    ) -> Result<BasicValue<'a>, BasicError> {
        let invalid = BasicError::Value(Asn1Error::InvalidReal);
        let header;
        let width;
        let pieces: &[&[u8]] = match self {
            Self::PlusZero => &[],
            Self::PlusInfinity => &[&[0x40]],
            Self::MinusInfinity => &[&[0x41]],
            Self::NotANumber => &[&[0x42]],
            Self::MinusZero => &[&[0x43]],
            Self::Binary {
                negative,
                magnitude,
                exponent,
            } => {
                let n = u8::try_from(exponent.len()).map_err(|_| invalid)?;
                let code = match n {
                    0 => return Err(invalid),
                    1 => 0,
                    2 => 1,
                    3 => 2,
                    _ => 3,
                };
                header = [if negative { 0xc0 | code } else { 0x80 | code }];
                width = [n];
                &[
                    &header,
                    if n > 3 { &width[..] } else { &[] },
                    exponent,
                    magnitude,
                ]
            }
            Self::Decimal {
                negative,
                coefficient,
                exponent,
            } => &[
                &[3],
                if negative { b"-" } else { b"" },
                coefficient,
                b".E",
                exponent,
            ],
        };
        let len = pieces
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .filter(|&n| n <= max_octets)
            .ok_or(BasicError::ContentsLimit)?;
        let dest = workspace
            .get_mut(..len)
            .ok_or(BasicError::WorkspaceTooSmall)?;
        match self {
            Self::Binary {
                magnitude,
                exponent,
                ..
            } if !binary_valid(magnitude, exponent) => return Err(invalid),
            Self::Decimal {
                coefficient,
                exponent,
                ..
            } if !decimal_valid(coefficient, exponent) => return Err(invalid),
            _ => {}
        }
        for (out, byte) in dest.iter_mut().zip(pieces.iter().flat_map(|p| p.iter())) {
            *out = *byte;
        }
        Ok(BasicValue {
            kind: BasicType::Real,
            contents: dest,
            agreement: false,
        })
    }
}
