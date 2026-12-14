//! Exact REAL contents without a conversion to host floating point.
use brynja_encoding_asn1::number::minimal_integer;

/// Normalized X.690 §11.3 value. Exponents are bytes, not machine integers.
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum Real<'a> {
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

fn nonzero_digits(digits: &[u8]) -> bool {
    matches!(digits.first(), Some(b'1'..=b'9')) && digits.iter().all(u8::is_ascii_digit)
}

pub(crate) fn parse(bytes: &[u8]) -> Option<Real<'_>> {
    match bytes {
        [] => Some(Real::PlusZero),
        [0x40] => Some(Real::PlusInfinity),
        [0x41] => Some(Real::MinusInfinity),
        [0x42] => Some(Real::NotANumber),
        [0x43] => Some(Real::MinusZero),
        [3, nr3 @ ..] => {
            let digits = nr3.strip_prefix(b"-").unwrap_or(nr3);
            let point = digits.iter().position(|&b| b == b'.')?;
            let (coefficient, suffix) = digits.split_at(point);
            let exponent = suffix.strip_prefix(b".E")?;
            (nonzero_digits(coefficient)
                && coefficient.last() != Some(&b'0')
                && (exponent == b"+0"
                    || nonzero_digits(exponent.strip_prefix(b"-").unwrap_or(exponent))))
            .then_some(Real::Decimal {
                negative: nr3.starts_with(b"-"),
                coefficient,
                exponent,
            })
        }
        [head @ (0x80..=0x83 | 0xc0..=0xc3), tail @ ..] => {
            // Binary only: base 2, no scaling, shortest exponent and odd mantissa.
            let (width, payload) = match head & 3 {
                0 => (1, tail),
                1 => (2, tail),
                2 => (3, tail),
                _ => {
                    let (&n, rest) = tail.split_first()?;
                    if n < 4 {
                        return None;
                    }
                    (usize::from(n), rest)
                }
            };
            let (exponent, magnitude) = payload.split_at_checked(width)?;
            (minimal_integer(exponent) && *magnitude.first()? != 0 && magnitude.last()? & 1 == 1)
                .then_some(Real::Binary {
                    negative: head & 0x40 != 0,
                    magnitude,
                    exponent,
                })
        }
        _ => None,
    }
}
